/** @type {import('tailwindcss').Config} */
// Aegis brand palette, night variant for the operator dashboard. The stock Tailwind
// names are remapped so every existing utility picks up the brand colours:
// slate = indigo-tinted neutrals, sky/violet/cyan = periwinkle accent,
// rose/pink = stain pink (threats), emerald = teal (allowed), amber/orange = review.
const night = { 50: '#F5F6FA', 100: '#ECEDF4', 200: '#DCDDE9', 300: '#B9BAD3', 400: '#9496B7', 500: '#6C6F97', 600: '#4C4E78', 700: '#363860', 800: '#26274B', 900: '#1A1B3A', 950: '#11102A' }
const accent = { 50: '#F1F0FE', 100: '#E2E1FC', 200: '#C9C8F8', 300: '#B3B1F4', 400: '#9C99EE', 500: '#7F7CE3', 600: '#6461D0', 700: '#4E4BB0', 800: '#3A3888', 900: '#2A2963', 950: '#1B1A42' }
const stain = { 50: '#FDF0F4', 100: '#FBE0E9', 200: '#F7C2D4', 300: '#F29BB8', 400: '#EC6E97', 500: '#DE4677', 600: '#C8305F', 700: '#A3244C', 800: '#7E1C3B', 900: '#5C152B', 950: '#3A0C1A' }
const teal = { 50: '#EAF8F5', 100: '#CDEFE7', 200: '#9FE0D1', 300: '#6ACDB8', 400: '#3DB89F', 500: '#1E9C84', 600: '#0C7364', 700: '#0A5C50', 800: '#08473F', 900: '#06342E', 950: '#03201C' }
const review = { 50: '#FDF6E9', 100: '#FAEAC9', 200: '#F5D594', 300: '#F0BE5F', 400: '#E9A538', 500: '#D18A1C', 600: '#9A5A00', 700: '#7A4700', 800: '#5C3600', 900: '#432700', 950: '#2A1800' }

export default {
  content: ['./index.html', './src/**/*.{js,ts,jsx,tsx}'],
  theme: {
    extend: {
      colors: {
        slate: night, sky: accent, violet: accent, cyan: accent, indigo: accent,
        rose: stain, pink: stain, emerald: teal, amber: review, orange: review,
      },
      fontFamily: {
        sans: ['"Schibsted Grotesk Variable"', '"Schibsted Grotesk"', 'ui-sans-serif', 'system-ui', 'sans-serif'],
        mono: ['"JetBrains Mono"', 'ui-monospace', 'SFMono-Regular', 'Menlo', 'monospace'],
      },
    },
  },
  plugins: [],
}
