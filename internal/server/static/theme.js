// The theme the person chose, applied before the first paint. This file is
// loaded synchronously in <head>, before the stylesheet, so the very first
// paint already uses the chosen theme: the sign-in page included.
//
// The key under which the theme is stored is defined here and shared with
// nav.js (the theme menu): one key, "aja-theme", for both. Do not rename it:
// people's stored choice must survive.
window.THEME_KEY = "aja-theme";

(() => {
  // The themes a reader may choose, and the one they get when they have
  // chosen nothing: the dark theme, whatever their system asks for.
  const THEMES = ["light", "dark", "system"];
  const DEFAULT_THEME = "dark";

  // The <meta name="theme-color"> follows the theme: the light accent of the
  // page (as in ui_templates.html) and the dark background of theme.css.
  const THEME_COLORS = { light: "#2457d6", dark: "#0D1117" };

  // setThemeColor sets the theme-color meta tag to match the theme.
  window.setThemeColor = (theme) => {
    const meta = document.querySelector('meta[name="theme-color"]');
    if (meta) {
      meta.setAttribute("content", THEME_COLORS[theme] || THEME_COLORS.dark);
    }
  };

  let stored = null;
  try {
    stored = localStorage.getItem(window.THEME_KEY);
  } catch {
    // Storage unavailable (private mode, blocked storage): the default theme.
  }
  const theme = THEMES.includes(stored) ? stored : DEFAULT_THEME;
  document.documentElement.setAttribute("data-theme", theme);
  window.setThemeColor(theme);
})();
