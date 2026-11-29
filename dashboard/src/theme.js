// The viewer's theme: 'light', 'dark' or 'system'. Dark is the default, the look of the logo, and
// index.html already carries it so the first paint is dark. Only a choice other than the default is
// remembered, so a later change of default still reaches everyone who never picked one.
const KEY = 'iast-theme'
const DEFAULT = 'dark'
const CHOICES = ['light', 'dark', 'system']

export function savedTheme() {
  try {
    const saved = localStorage.getItem(KEY)
    return CHOICES.includes(saved) ? saved : DEFAULT
  } catch {
    return DEFAULT
  }
}

export function applyTheme(theme) {
  const root = document.documentElement
  // 'system' drops the attribute, so the stylesheet's media query follows the OS.
  if (theme === 'light' || theme === 'dark') root.dataset.theme = theme
  else delete root.dataset.theme
  try {
    if (theme === DEFAULT) localStorage.removeItem(KEY)
    else if (CHOICES.includes(theme)) localStorage.setItem(KEY, theme)
  } catch {
    // private mode or blocked storage: the choice just is not remembered
  }
}
