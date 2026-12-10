// Applies the saved theme before the first paint, so a dark-mode page never flashes white. No saved theme (or
// "system") follows the operating system; `src/lib/theme.ts` keeps following it after the app starts.
try {
  var theme = localStorage.getItem("theme")
  if (theme === "dark" || (theme !== "light" && matchMedia("(prefers-color-scheme: dark)").matches)) {
    document.documentElement.classList.add("dark")
  }
} catch (error) {
  console.error(error)
}
