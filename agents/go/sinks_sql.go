package kova

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"strings"

	"github.com/javixeneize/kova/agents/go/detection"
)

// AnalyzeSQL inspects a SQL statement against the active request's untrusted sources.
// Parameterized placeholders (?, $1, %s) never trigger findings.
func AnalyzeSQL(rc *RequestContext, statement, dialect, sink string) *Finding {
	if rc == nil || statement == "" {
		return nil
	}
	if dialect == "" {
		dialect = detection.DialectSQLite
	}
	if sink == "" {
		sink = "database/sql"
	}
	tokens := detection.TokenizeSQL(statement, dialect)
	broken := detection.SQLIsBroken(statement, tokens)
	minLen := ActiveConfig().MinLength

	var bestVerdict string
	var bestSrc Source
	for _, src := range rc.Sources() {
		v := src.Value
		if len(v) < minLen && !(detection.SQLHasMeta(v, dialect) && (broken || len(v) >= 2)) {
			// Single-character lone quote/delimiter (e.g. `'`) still breaks syntax when broken == true.
			if !(broken && detection.SQLHasMeta(v, dialect)) {
				continue
			}
		}
		verdict := detection.ClassifySQL(statement, v, tokens, dialect)
		if verdict != "" && detection.SQLRank(verdict) > detection.SQLRank(bestVerdict) {
			bestVerdict = verdict
			bestSrc = src
			if bestVerdict == detection.SQLStructure {
				break
			}
		}
	}
	if bestVerdict == "" {
		return nil
	}

	var kind, conf, msg string
	switch bestVerdict {
	case detection.SQLStructure:
		kind = "exploit"
		conf = "high"
		msg = "Request input altered the structure of a SQL statement"
	case detection.SQLLiteral:
		kind = "vulnerable"
		conf = "high"
		msg = "Request input was concatenated into a SQL string literal"
	case detection.SQLNumber:
		kind = "vulnerable"
		conf = "medium"
		msg = "Request input was concatenated into a SQL numeric expression"
	case detection.SQLIdentifier:
		kind = "vulnerable"
		conf = "medium"
		msg = "Request input chose a SQL identifier or keyword"
	default:
		return nil
	}

	return Emit(rc, "sql-injection", 89, kind, conf, msg, sink, statement, bestSrc, DefaultEmitOptions())
}

// CheckSQL inspects a SQL query for direct integrations (pgx, sqlx, GORM Raw/Exec) and returns
// *BlockedError when RASP block mode prevents an active SQL injection exploit.
func CheckSQL(ctx context.Context, query, dialect, sink string) error {
	if !ActiveConfig().Enabled || Busy() || query == "" {
		return nil
	}
	rc := FromContext(ctx)
	if rc == nil {
		return nil
	}
	var finding *Finding
	func() {
		g := Guard()
		defer g.Close()
		defer func() {
			if r := recover(); r != nil {
				logDebug("sql check panicked (failing open): %v", r)
				finding = nil
			}
		}()
		finding = AnalyzeSQL(rc, query, dialect, sink)
	}()
	if finding != nil && finding.Blocked {
		return NewBlockedError(finding)
	}
	return nil
}

// InferSQLDialect maps a Go database/sql driver name to Kova's SQL dialect.
func InferSQLDialect(driverName string) string {
	d := strings.ToLower(strings.TrimSpace(driverName))
	switch {
	case strings.Contains(d, "postgres"), strings.Contains(d, "pgx"), d == "pq":
		return detection.DialectPostgres
	case strings.Contains(d, "mysql"), strings.Contains(d, "maria"):
		return detection.DialectMySQL
	default:
		return detection.DialectSQLite
	}
}

// OpenSQL opens a *sql.DB whose driver is transparently wrapped by Kova to inspect every Query,
// Exec, Prepare, Tx, and Conn statement before it reaches the database.
func OpenSQL(driverName, dataSourceName string) (*sql.DB, error) {
	InitAgent()
	probe, err := sql.Open(driverName, dataSourceName)
	if err != nil {
		return nil, err
	}
	baseDrv := probe.Driver()
	_ = probe.Close()

	dialect := InferSQLDialect(driverName)
	if dc, ok := baseDrv.(driver.DriverContext); ok {
		baseConn, err := dc.OpenConnector(dataSourceName)
		if err != nil {
			return nil, err
		}
		return sql.OpenDB(&kovaSQLConnector{
			inner:      baseConn,
			baseDriver: baseDrv,
			driverName: driverName,
			dialect:    dialect,
		}), nil
	}
	return sql.OpenDB(&kovaSQLConnector{
		dsn:        dataSourceName,
		baseDriver: baseDrv,
		driverName: driverName,
		dialect:    dialect,
	}), nil
}

// HookSQLOpen replaces sql.Open in -toolexec instrumented packages.
func HookSQLOpen(driverName, dataSourceName string) (*sql.DB, error) {
	return OpenSQL(driverName, dataSourceName)
}

// WrapSQLDriver wraps a database/sql/driver.Driver with Kova SQL injection inspection.
func WrapSQLDriver(base driver.Driver, dialect string) driver.Driver {
	if base == nil {
		return nil
	}
	if dialect == "" {
		dialect = detection.DialectSQLite
	}
	return &kovaSQLDriver{base: base, dialect: dialect}
}

type kovaSQLDriver struct {
	base    driver.Driver
	dialect string
}

func (d *kovaSQLDriver) Open(name string) (driver.Conn, error) {
	c, err := d.base.Open(name)
	if err != nil {
		return nil, err
	}
	return &kovaSQLConn{inner: c, dialect: d.dialect}, nil
}

func (d *kovaSQLDriver) OpenConnector(name string) (driver.Connector, error) {
	if dc, ok := d.base.(driver.DriverContext); ok {
		inner, err := dc.OpenConnector(name)
		if err != nil {
			return nil, err
		}
		return &kovaSQLConnector{inner: inner, baseDriver: d.base, dialect: d.dialect}, nil
	}
	return &kovaSQLConnector{dsn: name, baseDriver: d.base, dialect: d.dialect}, nil
}

type kovaSQLConnector struct {
	inner      driver.Connector
	baseDriver driver.Driver
	driverName string
	dsn        string
	dialect    string
}

func (c *kovaSQLConnector) Connect(ctx context.Context) (driver.Conn, error) {
	if c.inner != nil {
		conn, err := c.inner.Connect(ctx)
		if err != nil {
			return nil, err
		}
		return &kovaSQLConn{inner: conn, dialect: c.dialect}, nil
	}
	conn, err := c.baseDriver.Open(c.dsn)
	if err != nil {
		return nil, err
	}
	return &kovaSQLConn{inner: conn, dialect: c.dialect}, nil
}

func (c *kovaSQLConnector) Driver() driver.Driver {
	return &kovaSQLDriver{base: c.baseDriver, dialect: c.dialect}
}

type kovaSQLConn struct {
	inner   driver.Conn
	dialect string
}

func (c *kovaSQLConn) Prepare(query string) (driver.Stmt, error) {
	if err := CheckSQL(context.Background(), query, c.dialect, "database/sql.Prepare"); err != nil {
		return nil, err
	}
	stmt, err := c.inner.Prepare(query)
	if err != nil {
		return nil, err
	}
	return &kovaSQLStmt{inner: stmt, query: query, dialect: c.dialect}, nil
}

func (c *kovaSQLConn) PrepareContext(ctx context.Context, query string) (driver.Stmt, error) {
	if err := CheckSQL(ctx, query, c.dialect, "database/sql.PrepareContext"); err != nil {
		return nil, err
	}
	if pc, ok := c.inner.(driver.ConnPrepareContext); ok {
		stmt, err := pc.PrepareContext(ctx, query)
		if err != nil {
			return nil, err
		}
		return &kovaSQLStmt{inner: stmt, query: query, dialect: c.dialect}, nil
	}
	stmt, err := c.inner.Prepare(query)
	if err != nil {
		return nil, err
	}
	return &kovaSQLStmt{inner: stmt, query: query, dialect: c.dialect}, nil
}

func (c *kovaSQLConn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	if ec, ok := c.inner.(driver.ExecerContext); ok {
		if err := CheckSQL(ctx, query, c.dialect, "database/sql.Exec"); err != nil {
			return nil, err
		}
		return ec.ExecContext(ctx, query, args)
	}
	return nil, driver.ErrSkip
}

func (c *kovaSQLConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	if qc, ok := c.inner.(driver.QueryerContext); ok {
		if err := CheckSQL(ctx, query, c.dialect, "database/sql.Query"); err != nil {
			return nil, err
		}
		return qc.QueryContext(ctx, query, args)
	}
	return nil, driver.ErrSkip
}

func (c *kovaSQLConn) Begin() (driver.Tx, error) {
	return c.inner.Begin() //nolint:staticcheck // required by driver.Conn interface
}

func (c *kovaSQLConn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	if bt, ok := c.inner.(driver.ConnBeginTx); ok {
		return bt.BeginTx(ctx, opts)
	}
	if opts.Isolation != driver.IsolationLevel(sql.LevelDefault) || opts.ReadOnly {
		return nil, errors.New("kova sql driver: underlying driver does not support BeginTx options")
	}
	return c.inner.Begin() //nolint:staticcheck
}

func (c *kovaSQLConn) Ping(ctx context.Context) error {
	if p, ok := c.inner.(driver.Pinger); ok {
		return p.Ping(ctx)
	}
	return nil
}

func (c *kovaSQLConn) ResetSession(ctx context.Context) error {
	if rs, ok := c.inner.(driver.SessionResetter); ok {
		return rs.ResetSession(ctx)
	}
	return nil
}

func (c *kovaSQLConn) IsValid() bool {
	if v, ok := c.inner.(driver.Validator); ok {
		return v.IsValid()
	}
	return true
}

func (c *kovaSQLConn) CheckNamedValue(nv *driver.NamedValue) error {
	if nvc, ok := c.inner.(driver.NamedValueChecker); ok {
		return nvc.CheckNamedValue(nv)
	}
	return driver.ErrSkip
}

func (c *kovaSQLConn) Close() error {
	return c.inner.Close()
}

type kovaSQLStmt struct {
	inner   driver.Stmt
	query   string
	dialect string
}

func (s *kovaSQLStmt) Close() error  { return s.inner.Close() }
func (s *kovaSQLStmt) NumInput() int { return s.inner.NumInput() }

func (s *kovaSQLStmt) Exec(args []driver.Value) (driver.Result, error) {
	return s.inner.Exec(args) //nolint:staticcheck
}

func (s *kovaSQLStmt) Query(args []driver.Value) (driver.Rows, error) {
	return s.inner.Query(args) //nolint:staticcheck
}

func (s *kovaSQLStmt) ExecContext(ctx context.Context, args []driver.NamedValue) (driver.Result, error) {
	if ec, ok := s.inner.(driver.StmtExecContext); ok {
		return ec.ExecContext(ctx, args)
	}
	vals, err := namedToValues(args)
	if err != nil {
		return nil, err
	}
	return s.inner.Exec(vals) //nolint:staticcheck
}

func (s *kovaSQLStmt) QueryContext(ctx context.Context, args []driver.NamedValue) (driver.Rows, error) {
	if qc, ok := s.inner.(driver.StmtQueryContext); ok {
		return qc.QueryContext(ctx, args)
	}
	vals, err := namedToValues(args)
	if err != nil {
		return nil, err
	}
	return s.inner.Query(vals) //nolint:staticcheck
}

func namedToValues(args []driver.NamedValue) ([]driver.Value, error) {
	out := make([]driver.Value, len(args))
	for i, a := range args {
		if a.Name != "" {
			return nil, errors.New("kova sql stmt: named parameters not supported by legacy driver")
		}
		out[i] = a.Value
	}
	return out, nil
}
