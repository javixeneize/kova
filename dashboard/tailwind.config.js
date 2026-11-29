/** @type {import('tailwindcss').Config} */
// Colors are CSS variables (see src/style.css), so light and dark mode swap in one place. Wrapping
// them in color-mix lets opacity modifiers work on them too: without it Tailwind cannot apply
// bg-surface/90 or border-critical/30 to a var() and silently emits no CSS for those classes.
const themed = (name) => `color-mix(in srgb, var(--${name}) calc(<alpha-value> * 100%), transparent)`

export default {
  content: ['./index.html', './src/**/*.{vue,js}'],
  theme: {
    extend: {
      colors: {
        page: themed('page'),
        surface: themed('surface'),
        'surface-2': themed('surface-2'),
        'surface-3': themed('surface-3'),
        ink: themed('ink'),
        'ink-2': themed('ink-2'),
        muted: themed('muted'),
        line: themed('line'),
        accent: themed('accent'),
        'accent-2': themed('accent-2'),
        'accent-ink': themed('accent-ink'),
        'accent-soft': themed('accent-soft'),
        critical: themed('critical'),
        serious: themed('serious'),
        warning: themed('warning'),
        good: themed('good'),
      },
      fontFamily: {
        sans: ['system-ui', '-apple-system', '"Segoe UI"', 'Roboto', 'sans-serif'],
        mono: ['ui-monospace', 'SFMono-Regular', 'Menlo', 'Consolas', 'monospace'],
      },
      boxShadow: {
        card: 'var(--shadow)',
        pop: 'var(--shadow-pop)',
      },
    },
  },
  plugins: [],
}
