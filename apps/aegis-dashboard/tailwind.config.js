/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{js,ts,jsx,tsx}'],
  theme: {
    extend: {
      fontFamily: {
        display: ['"Space Grotesk"', '"IBM Plex Sans"', 'system-ui', 'sans-serif'],
        sans: ['"IBM Plex Sans"', 'system-ui', '-apple-system', 'sans-serif'],
        mono: ['"JetBrains Mono"', 'ui-monospace', 'SFMono-Regular', 'Menlo', 'monospace'],
      },
      colors: {
        obsidian: {
          950: '#070708',
          900: '#0B0B0C',
          850: '#111113',
          800: '#17171A',
          750: '#1E1E22',
        },
        hairline: {
          DEFAULT: '#26262B',
          strong: '#34343C',
        },
        bone: '#F4F3EE',
        stone: '#9E9C95',
        ash: '#62615B',
        vermilion: {
          DEFAULT: '#FF4F17',
          dim: '#CC3B0D',
        },
        phosphor: '#4ADE80',
        amberx: '#F59E0B',
        crimson: '#EF4444',
      },
    },
  },
  plugins: [],
};
