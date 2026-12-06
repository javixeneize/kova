package toolexec

import (
	"bytes"
	"fmt"
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"path"
	"strconv"
	"strings"
)

// KovaImportPath is the canonical Go import path of the Kova runtime package.
const KovaImportPath = "github.com/javixeneize/kova/agents/go"

// ArgWrapper describes wrapping a specific argument of a third-party/stdlib call
// (e.g. `lambda.Start(fn)` -> `lambda.Start(_kova.WrapLambda(fn))`) without requiring
// Kova itself to import the target library.
type ArgWrapper struct {
	ArgIndex int
	HookFunc string
}

// DefaultRewrites maps "<importPath>.<funcName>" to the corresponding exported function in package kova.
var DefaultRewrites = map[string]string{
	"net/http.ListenAndServe":    "HookListenAndServe",
	"net/http.ListenAndServeTLS": "HookListenAndServeTLS",
	"net/http.HandleFunc":        "HookHandleFunc",
	"net/http.Handle":            "HookHandle",
	"net/http.Redirect":          "HookHTTPRedirect",
	"net/http.SetCookie":         "HookHTTPSetCookie",
	"net/http.ServeFile":         "HookHTTPServeFile",
	"net/http.Get":               "HookHTTPGet",
	"net/http.Head":              "HookHTTPHead",
	"net/http.Post":              "HookHTTPPost",
	"net/http.PostForm":          "HookHTTPPostForm",
	"database/sql.Open":          "HookSQLOpen",
	"os.Open":                    "HookOpen",
	"os.ReadFile":                "HookReadFile",
	"os.OpenFile":                "HookOpenFile",
	"os.WriteFile":               "HookWriteFile",
	"os.Remove":                  "HookRemove",
	"os.RemoveAll":               "HookRemoveAll",
	"os.DirFS":                   "HookDirFS",
	"os/exec.Command":            "HookExecCommand",
	"os/exec.CommandContext":     "HookExecCommandContext",
	"text/template.ParseFiles":   "HookTextTemplateParseFiles",
	"html/template.ParseFiles":   "HookHTMLTemplateParseFiles",
	"crypto/md5.Sum":                 "HookMD5Sum",
	"crypto/md5.New":                 "HookMD5New",
	"crypto/sha1.Sum":                "HookSHA1Sum",
	"crypto/sha1.New":                "HookSHA1New",
	"crypto/sha256.Sum256":           "HookSHA256Sum256",
	"crypto/sha256.New":              "HookSHA256New",
	"crypto/sha256.Sum224":           "HookSHA256Sum224",
	"crypto/sha256.New224":           "HookSHA256New224",
	"crypto/sha512.Sum512":           "HookSHA512Sum512",
	"crypto/sha512.New":              "HookSHA512New",
	"crypto/sha512.Sum384":           "HookSHA512Sum384",
	"crypto/sha512.New384":           "HookSHA512New384",
	"crypto/hmac.New":                "HookHMACNew",
	"crypto/aes.NewCipher":           "HookAESNewCipher",
	"crypto/cipher.NewGCM":           "HookCipherNewGCM",
	"crypto/cipher.NewCBCEncrypter":  "HookCipherNewCBCEncrypter",
	"crypto/cipher.NewCBCDecrypter":  "HookCipherNewCBCDecrypter",
	"crypto/des.NewCipher":           "HookDESNewCipher",
	"crypto/des.NewTripleDESCipher":  "HookDESNewTripleDESCipher",
	"crypto/rc4.NewCipher":           "HookRC4NewCipher",
	"crypto/rsa.GenerateKey":         "HookRSAGenerateKey",
	"crypto/ecdsa.GenerateKey":       "HookECDSAGenerateKey",
	"crypto/ed25519.GenerateKey":     "HookEd25519GenerateKey",
	"crypto/tls.Dial":                "HookTLSDial",
	"crypto/tls.DialWithDialer":      "HookTLSDialWithDialer",
	"encoding/gob.NewDecoder":        "HookGobNewDecoder",
	"regexp.Compile":             "HookRegexpCompile",
	"regexp.CompilePOSIX":        "HookRegexpCompilePOSIX",
	"regexp.MustCompile":         "HookRegexpMustCompile",
	"regexp.MustCompilePOSIX":    "HookRegexpMustCompilePOSIX",
}

// DefaultArgWrappers maps "<importPath>.<funcName>" to an argument wrapper hook in package kova.
var DefaultArgWrappers = map[string]ArgWrapper{
	"github.com/aws/aws-lambda-go/lambda.Start":                  {ArgIndex: 0, HookFunc: "WrapLambda"},
	"github.com/aws/aws-lambda-go/lambda.StartWithOptions":       {ArgIndex: 0, HookFunc: "WrapLambda"},
	"github.com/aws/aws-lambda-go/lambda.StartWithContext":       {ArgIndex: 1, HookFunc: "WrapLambda"},
	"github.com/aws/aws-lambda-go/lambda.StartHandler":           {ArgIndex: 0, HookFunc: "WrapLambdaHandler"},
	"github.com/aws/aws-lambda-go/lambda.StartHandlerWithContext": {ArgIndex: 1, HookFunc: "WrapLambdaHandler"},
}

// RewriteOptions controls AST instrumentation for a single Go source file.
type RewriteOptions struct {
	// InjectInit adds `func init() { _kova.InitAgent() }` when the file declares `package main`.
	InjectInit bool
	// Rewrites overrides DefaultRewrites when non-nil.
	Rewrites map[string]string
	// ArgWrappers overrides DefaultArgWrappers when non-nil.
	ArgWrappers map[string]ArgWrapper
}

// RewriteFile parses a Go source file and rewrites matching stdlib entrypoint/sink calls to
// Kova compile-time hooks while preserving original file/line positions via //line directives.
// If src is nil, origPath is read from disk.
// Returns (rewrittenBytes, true, nil) if modified, or (nil, false, nil) if no rewrite was needed.
func RewriteFile(origPath string, src []byte, opts RewriteOptions) ([]byte, bool, error) {
	fset := token.NewFileSet()
	var srcArg any
	if src != nil {
		srcArg = src
	}
	file, err := parser.ParseFile(fset, origPath, srcArg, parser.ParseComments)
	if err != nil {
		return nil, false, fmt.Errorf("parse %s: %w", origPath, err)
	}
	if file.Name == nil {
		return nil, false, nil
	}

	rewrites := opts.Rewrites
	if rewrites == nil {
		rewrites = DefaultRewrites
	}
	argWrappers := opts.ArgWrappers
	if argWrappers == nil {
		argWrappers = DefaultArgWrappers
	}

	// Build local import alias -> canonical import path map.
	importedAliases := make(map[string]string)
	aliasSpecs := make(map[string]*ast.ImportSpec)
	usedNames := make(map[string]bool)
	for _, imp := range file.Imports {
		if imp.Path == nil {
			continue
		}
		impPath, err := strconv.Unquote(imp.Path.Value)
		if err != nil || impPath == "" {
			continue
		}
		var local string
		if imp.Name != nil {
			local = imp.Name.Name
			if local == "_" || local == "." {
				continue
			}
		} else {
			local = defaultImportName(impPath)
		}
		importedAliases[local] = impPath
		aliasSpecs[local] = imp
		usedNames[local] = true
	}

	// Collect top-level identifiers so our injected Kova alias never collides.
	ast.Inspect(file, func(n ast.Node) bool {
		if id, ok := n.(*ast.Ident); ok {
			usedNames[id.Name] = true
		}
		return true
	})

	kovaAlias := pickUniqueAlias("_kova", usedNames)

	rewrittenAliases := make(map[string]bool)
	changed := false

	if len(importedAliases) > 0 && (len(rewrites) > 0 || len(argWrappers) > 0) {
		w := &scopeRewriter{
			importedAliases:  importedAliases,
			rewrites:         rewrites,
			argWrappers:      argWrappers,
			kovaAlias:        kovaAlias,
			rewrittenAliases: rewrittenAliases,
		}
		for _, decl := range file.Decls {
			w.walkDecl(decl)
		}
		changed = w.changed
	}

	injectInit := opts.InjectInit && file.Name.Name == "main"
	if !changed && !injectInit {
		return nil, false, nil
	}

	// Convert any import alias whose last remaining references were rewritten into blank `_`
	// imports so package init() side effects remain intact without causing unused-import errors.
	if len(rewrittenAliases) > 0 {
		stillUsed := collectUsedPackageAliases(file, rewrittenAliases)
		for alias := range rewrittenAliases {
			if !stillUsed[alias] {
				if spec := aliasSpecs[alias]; spec != nil {
					spec.Name = ast.NewIdent("_")
				}
			}
		}
	}

	// Inject `import _kova "github.com/javixeneize/kova/agents/go"`.
	kovaImportDecl := &ast.GenDecl{
		Tok: token.IMPORT,
		Specs: []ast.Spec{
			&ast.ImportSpec{
				Name: ast.NewIdent(kovaAlias),
				Path: &ast.BasicLit{
					Kind:  token.STRING,
					Value: strconv.Quote(KovaImportPath),
				},
			},
		},
	}
	insertAt := 0
	for i, d := range file.Decls {
		if gd, ok := d.(*ast.GenDecl); ok && gd.Tok == token.IMPORT {
			insertAt = i + 1
			continue
		}
		break
	}
	newDecls := make([]ast.Decl, 0, len(file.Decls)+2)
	newDecls = append(newDecls, file.Decls[:insertAt]...)
	newDecls = append(newDecls, kovaImportDecl)
	newDecls = append(newDecls, file.Decls[insertAt:]...)

	if injectInit {
		initDecl := &ast.FuncDecl{
			Name: ast.NewIdent("init"),
			Type: &ast.FuncType{Params: &ast.FieldList{}},
			Body: &ast.BlockStmt{
				List: []ast.Stmt{
					&ast.ExprStmt{
						X: &ast.CallExpr{
							Fun: &ast.SelectorExpr{
								X:   ast.NewIdent(kovaAlias),
								Sel: ast.NewIdent("InitAgent"),
							},
						},
					},
				},
			},
		}
		newDecls = append(newDecls, initDecl)
	}
	file.Decls = newDecls

	var buf bytes.Buffer
	cfg := printer.Config{
		Mode:     printer.SourcePos | printer.TabIndent,
		Tabwidth: 8,
	}
	if err := cfg.Fprint(&buf, fset, file); err != nil {
		return nil, false, fmt.Errorf("print %s: %w", origPath, err)
	}
	return buf.Bytes(), true, nil
}

func defaultImportName(importPath string) string {
	base := path.Base(importPath)
	// Handle major version suffixes like github.com/foo/bar/v2
	if strings.HasPrefix(base, "v") && len(base) > 1 {
		if _, err := strconv.Atoi(base[1:]); err == nil {
			parent := path.Base(path.Dir(importPath))
			if parent != "." && parent != "/" {
				base = parent
			}
		}
	}
	if idx := strings.LastIndexByte(base, '-'); idx >= 0 && idx < len(base)-1 {
		base = base[idx+1:]
	}
	return base
}

func pickUniqueAlias(base string, used map[string]bool) string {
	if !used[base] {
		return base
	}
	for i := 1; ; i++ {
		cand := fmt.Sprintf("%s%d", base, i)
		if !used[cand] {
			return cand
		}
	}
}

// scopeRewriter walks an AST tracking lexical scopes so shadowed local variables
// (e.g. `os := "linux"` or `http := myClient`) are never mistakenly rewritten.
type scopeRewriter struct {
	importedAliases  map[string]string
	rewrites         map[string]string
	argWrappers      map[string]ArgWrapper
	kovaAlias        string
	rewrittenAliases map[string]bool
	scopes           []map[string]bool
	changed          bool
}

func (w *scopeRewriter) push() {
	w.scopes = append(w.scopes, make(map[string]bool))
}

func (w *scopeRewriter) pop() {
	if len(w.scopes) > 0 {
		w.scopes = w.scopes[:len(w.scopes)-1]
	}
}

func (w *scopeRewriter) define(name string) {
	if name == "" || name == "_" || len(w.scopes) == 0 {
		return
	}
	w.scopes[len(w.scopes)-1][name] = true
}

func (w *scopeRewriter) isShadowed(name string) bool {
	for i := len(w.scopes) - 1; i >= 0; i-- {
		if w.scopes[i][name] {
			return true
		}
	}
	return false
}

func (w *scopeRewriter) defineFieldList(fl *ast.FieldList) {
	if fl == nil {
		return
	}
	for _, f := range fl.List {
		for _, n := range f.Names {
			w.define(n.Name)
		}
	}
}

func (w *scopeRewriter) walkDecl(d ast.Decl) {
	switch decl := d.(type) {
	case *ast.FuncDecl:
		w.push()
		w.defineFieldList(decl.Recv)
		if decl.Type != nil {
			w.defineFieldList(decl.Type.Params)
			w.defineFieldList(decl.Type.Results)
		}
		if decl.Body != nil {
			w.walkBlock(decl.Body, false)
		}
		w.pop()
	case *ast.GenDecl:
		if decl.Tok == token.IMPORT {
			return
		}
		for _, spec := range decl.Specs {
			if vs, ok := spec.(*ast.ValueSpec); ok {
				for _, val := range vs.Values {
					w.walkExpr(val)
				}
			}
		}
	}
}

func (w *scopeRewriter) walkBlock(b *ast.BlockStmt, pushScope bool) {
	if b == nil {
		return
	}
	if pushScope {
		w.push()
		defer w.pop()
	}
	for _, stmt := range b.List {
		w.walkStmt(stmt)
	}
}

func (w *scopeRewriter) walkStmt(s ast.Stmt) {
	if s == nil {
		return
	}
	switch st := s.(type) {
	case *ast.BlockStmt:
		w.walkBlock(st, true)
	case *ast.DeclStmt:
		if gd, ok := st.Decl.(*ast.GenDecl); ok {
			for _, spec := range gd.Specs {
				if vs, ok := spec.(*ast.ValueSpec); ok {
					for _, val := range vs.Values {
						w.walkExpr(val)
					}
					for _, n := range vs.Names {
						w.define(n.Name)
					}
				}
			}
		}
	case *ast.AssignStmt:
		for _, rhs := range st.Rhs {
			w.walkExpr(rhs)
		}
		if st.Tok == token.DEFINE {
			for _, lhs := range st.Lhs {
				if id, ok := lhs.(*ast.Ident); ok {
					w.define(id.Name)
				}
			}
		} else {
			for _, lhs := range st.Lhs {
				w.walkExpr(lhs)
			}
		}
	case *ast.ExprStmt:
		w.walkExpr(st.X)
	case *ast.GoStmt:
		if st.Call != nil {
			w.walkExpr(st.Call)
		}
	case *ast.DeferStmt:
		if st.Call != nil {
			w.walkExpr(st.Call)
		}
	case *ast.ReturnStmt:
		for _, r := range st.Results {
			w.walkExpr(r)
		}
	case *ast.SendStmt:
		w.walkExpr(st.Chan)
		w.walkExpr(st.Value)
	case *ast.IncDecStmt:
		w.walkExpr(st.X)
	case *ast.LabeledStmt:
		w.walkStmt(st.Stmt)
	case *ast.IfStmt:
		w.push()
		w.walkStmt(st.Init)
		w.walkExpr(st.Cond)
		w.walkBlock(st.Body, true)
		w.walkStmt(st.Else)
		w.pop()
	case *ast.ForStmt:
		w.push()
		w.walkStmt(st.Init)
		w.walkExpr(st.Cond)
		w.walkStmt(st.Post)
		w.walkBlock(st.Body, true)
		w.pop()
	case *ast.RangeStmt:
		w.push()
		w.walkExpr(st.X)
		if st.Tok == token.DEFINE {
			if id, ok := st.Key.(*ast.Ident); ok {
				w.define(id.Name)
			}
			if id, ok := st.Value.(*ast.Ident); ok {
				w.define(id.Name)
			}
		} else {
			w.walkExpr(st.Key)
			w.walkExpr(st.Value)
		}
		w.walkBlock(st.Body, true)
		w.pop()
	case *ast.SwitchStmt:
		w.push()
		w.walkStmt(st.Init)
		w.walkExpr(st.Tag)
		w.walkBlock(st.Body, false)
		w.pop()
	case *ast.TypeSwitchStmt:
		w.push()
		w.walkStmt(st.Init)
		w.walkStmt(st.Assign)
		w.walkBlock(st.Body, false)
		w.pop()
	case *ast.SelectStmt:
		w.walkBlock(st.Body, false)
	case *ast.CaseClause:
		w.push()
		for _, e := range st.List {
			w.walkExpr(e)
		}
		for _, item := range st.Body {
			w.walkStmt(item)
		}
		w.pop()
	case *ast.CommClause:
		w.push()
		w.walkStmt(st.Comm)
		for _, item := range st.Body {
			w.walkStmt(item)
		}
		w.pop()
	}
}

func (w *scopeRewriter) walkExpr(e ast.Expr) {
	if e == nil {
		return
	}
	switch ex := e.(type) {
	case *ast.CallExpr:
		for _, arg := range ex.Args {
			w.walkExpr(arg)
		}
		if sel, ok := ex.Fun.(*ast.SelectorExpr); ok {
			if xID, ok := sel.X.(*ast.Ident); ok && sel.Sel != nil {
				if impPath, imported := w.importedAliases[xID.Name]; imported && !w.isShadowed(xID.Name) {
					key := impPath + "." + sel.Sel.Name
					if hookFn, match := w.rewrites[key]; match {
						w.rewrittenAliases[xID.Name] = true
						sel.X = &ast.Ident{NamePos: xID.NamePos, Name: w.kovaAlias}
						sel.Sel = &ast.Ident{NamePos: sel.Sel.NamePos, Name: hookFn}
						w.changed = true
						return
					}
					if aw, match := w.argWrappers[key]; match && aw.ArgIndex >= 0 && aw.ArgIndex < len(ex.Args) {
						origArg := ex.Args[aw.ArgIndex]
						ex.Args[aw.ArgIndex] = &ast.CallExpr{
							Fun: &ast.SelectorExpr{
								X:   &ast.Ident{NamePos: origArg.Pos(), Name: w.kovaAlias},
								Sel: ast.NewIdent(aw.HookFunc),
							},
							Args: []ast.Expr{origArg},
						}
						w.changed = true
						return
					}
				}
			} else if recvCall, ok := sel.X.(*ast.CallExpr); ok && sel.Sel != nil && sel.Sel.Name == "Parse" && len(ex.Args) == 1 {
				// Rewrite `text/template.New(...).Parse(src)` and `html/template.New(...).Parse(src)`
				// to `_kova.HookTextTemplateParse(template.New(...), src)` / `_kova.HookHTMLTemplateParse(...)`.
				if innerSel, ok := recvCall.Fun.(*ast.SelectorExpr); ok {
					if xID, ok := innerSel.X.(*ast.Ident); ok && innerSel.Sel != nil && innerSel.Sel.Name == "New" {
						if impPath, imported := w.importedAliases[xID.Name]; imported && !w.isShadowed(xID.Name) {
							var hookFn string
							if impPath == "text/template" {
								hookFn = "HookTextTemplateParse"
							} else if impPath == "html/template" {
								hookFn = "HookHTMLTemplateParse"
							}
							if hookFn != "" {
								w.walkExpr(recvCall)
								ex.Fun = &ast.SelectorExpr{
									X:   &ast.Ident{NamePos: sel.Sel.NamePos, Name: w.kovaAlias},
									Sel: &ast.Ident{NamePos: sel.Sel.NamePos, Name: hookFn},
								}
								ex.Args = []ast.Expr{recvCall, ex.Args[0]}
								w.changed = true
								return
							}
						}
					}
				}
			}
		}
		w.walkExpr(ex.Fun)
	case *ast.FuncLit:
		w.push()
		if ex.Type != nil {
			w.defineFieldList(ex.Type.Params)
			w.defineFieldList(ex.Type.Results)
		}
		w.walkBlock(ex.Body, false)
		w.pop()
	case *ast.BinaryExpr:
		w.walkExpr(ex.X)
		w.walkExpr(ex.Y)
	case *ast.UnaryExpr:
		w.walkExpr(ex.X)
	case *ast.ParenExpr:
		w.walkExpr(ex.X)
	case *ast.StarExpr:
		w.walkExpr(ex.X)
	case *ast.SelectorExpr:
		w.walkExpr(ex.X)
	case *ast.IndexExpr:
		w.walkExpr(ex.X)
		w.walkExpr(ex.Index)
	case *ast.IndexListExpr:
		w.walkExpr(ex.X)
		for _, idx := range ex.Indices {
			w.walkExpr(idx)
		}
	case *ast.SliceExpr:
		w.walkExpr(ex.X)
		w.walkExpr(ex.Low)
		w.walkExpr(ex.High)
		w.walkExpr(ex.Max)
	case *ast.TypeAssertExpr:
		w.walkExpr(ex.X)
	case *ast.CompositeLit:
		for _, elt := range ex.Elts {
			w.walkExpr(elt)
		}
	case *ast.KeyValueExpr:
		w.walkExpr(ex.Key)
		w.walkExpr(ex.Value)
	case *ast.Ellipsis:
		w.walkExpr(ex.Elt)
	}
}

// collectUsedPackageAliases returns the subset of candidate import aliases that are still
// referenced as unshadowed package qualifiers (`alias.Ident`) anywhere in file.Decls
// (expressions or type annotations).
func collectUsedPackageAliases(file *ast.File, candidates map[string]bool) map[string]bool {
	used := make(map[string]bool)
	var scopes []map[string]bool

	push := func() { scopes = append(scopes, make(map[string]bool)) }
	pop := func() {
		if len(scopes) > 0 {
			scopes = scopes[:len(scopes)-1]
		}
	}
	define := func(name string) {
		if name != "" && name != "_" && len(scopes) > 0 {
			scopes[len(scopes)-1][name] = true
		}
	}
	isShadowed := func(name string) bool {
		for i := len(scopes) - 1; i >= 0; i-- {
			if scopes[i][name] {
				return true
			}
		}
		return false
	}

	var walk func(n ast.Node)
	walkFieldList := func(fl *ast.FieldList, defNames bool) {
		if fl == nil {
			return
		}
		for _, f := range fl.List {
			walk(f.Type)
			if defNames {
				for _, name := range f.Names {
					define(name.Name)
				}
			}
		}
	}

	walk = func(n ast.Node) {
		if n == nil {
			return
		}
		switch node := n.(type) {
		case *ast.SelectorExpr:
			if id, ok := node.X.(*ast.Ident); ok {
				if candidates[id.Name] && !isShadowed(id.Name) {
					used[id.Name] = true
				}
			} else {
				walk(node.X)
			}
		case *ast.FuncDecl:
			push()
			walkFieldList(node.Recv, true)
			if node.Type != nil {
				walkFieldList(node.Type.TypeParams, true)
				walkFieldList(node.Type.Params, true)
				walkFieldList(node.Type.Results, true)
			}
			walk(node.Body)
			pop()
		case *ast.FuncLit:
			push()
			if node.Type != nil {
				walkFieldList(node.Type.Params, true)
				walkFieldList(node.Type.Results, true)
			}
			walk(node.Body)
			pop()
		case *ast.BlockStmt:
			push()
			for _, st := range node.List {
				walk(st)
			}
			pop()
		case *ast.AssignStmt:
			for _, r := range node.Rhs {
				walk(r)
			}
			if node.Tok == token.DEFINE {
				for _, l := range node.Lhs {
					if id, ok := l.(*ast.Ident); ok {
						define(id.Name)
					}
				}
			} else {
				for _, l := range node.Lhs {
					walk(l)
				}
			}
		case *ast.ValueSpec:
			walk(node.Type)
			for _, v := range node.Values {
				walk(v)
			}
			for _, name := range node.Names {
				define(name.Name)
			}
		case *ast.IfStmt:
			push()
			walk(node.Init)
			walk(node.Cond)
			walk(node.Body)
			walk(node.Else)
			pop()
		case *ast.ForStmt:
			push()
			walk(node.Init)
			walk(node.Cond)
			walk(node.Post)
			walk(node.Body)
			pop()
		case *ast.RangeStmt:
			push()
			walk(node.X)
			if node.Tok == token.DEFINE {
				if id, ok := node.Key.(*ast.Ident); ok {
					define(id.Name)
				}
				if id, ok := node.Value.(*ast.Ident); ok {
					define(id.Name)
				}
			} else {
				walk(node.Key)
				walk(node.Value)
			}
			walk(node.Body)
			pop()
		case *ast.SwitchStmt:
			push()
			walk(node.Init)
			walk(node.Tag)
			walk(node.Body)
			pop()
		case *ast.TypeSwitchStmt:
			push()
			walk(node.Init)
			walk(node.Assign)
			walk(node.Body)
			pop()
		case *ast.CaseClause:
			push()
			for _, e := range node.List {
				walk(e)
			}
			for _, st := range node.Body {
				walk(st)
			}
			pop()
		case *ast.CommClause:
			push()
			walk(node.Comm)
			for _, st := range node.Body {
				walk(st)
			}
			pop()
		default:
			ast.Inspect(n, func(child ast.Node) bool {
				if child == nil || child == n {
					return true
				}
				switch child.(type) {
				case *ast.SelectorExpr, *ast.FuncDecl, *ast.FuncLit, *ast.BlockStmt,
					*ast.AssignStmt, *ast.ValueSpec, *ast.IfStmt, *ast.ForStmt,
					*ast.RangeStmt, *ast.SwitchStmt, *ast.TypeSwitchStmt,
					*ast.CaseClause, *ast.CommClause:
					walk(child)
					return false
				}
				return true
			})
		}
	}

	for _, decl := range file.Decls {
		if gd, ok := decl.(*ast.GenDecl); ok && gd.Tok == token.IMPORT {
			continue
		}
		walk(decl)
	}
	return used
}
