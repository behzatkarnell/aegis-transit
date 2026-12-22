/** @type {import('tailwindcss').Config} */
export default {
  darkMode: 'class',
  content: ['./index.html', './src/**/*.{js,ts,jsx,tsx}'],
  theme: {
    extend: {
      fontFamily: {
        sans: ['"Plus Jakarta Sans"', 'system-ui', 'sans-serif'],
        mono: ['"IBM Plex Mono"', 'ui-monospace', 'monospace'],
      },
      colors: {
        canvas: 'rgb(var(--bg-canvas) / <alpha-value>)',
        surface: 'rgb(var(--bg-surface) / <alpha-value>)',
        subtle: 'rgb(var(--bg-subtle) / <alpha-value>)',
        ink: 'rgb(var(--text-ink) / <alpha-value>)',
        muted: 'rgb(var(--text-muted) / <alpha-value>)',
        line: 'rgb(var(--border-line) / <alpha-value>)',
        primary: 'rgb(var(--accent-primary) / <alpha-value>)',
        'primary-fg': 'rgb(var(--accent-primary-fg) / <alpha-value>)',
        ok: 'rgb(var(--accent-ok) / <alpha-value>)',
        warn: 'rgb(var(--accent-warn) / <alpha-value>)',
        err: 'rgb(var(--accent-err) / <alpha-value>)',
      },
    },
  },
  plugins: [],
};
