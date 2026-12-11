"use client";
import { createContext, useContext, useEffect, useState } from "react";
import { Moon, Sun } from "lucide-react";

type Theme = "dark" | "light";
export type ThemeMode = Theme | "system";

interface ThemeContextValue {
  /** What is on screen now. */
  theme:    Theme;
  /** What the person chose; "system" follows the device. */
  mode:     ThemeMode;
  toggle:   () => void;
  setTheme: (t: ThemeMode) => void;
}

const ThemeContext = createContext<ThemeContextValue>({
  theme:    "dark",
  mode:     "dark",
  toggle:   () => {},
  setTheme: () => {},
});

const KEY = "sw-theme";
const isMode = (v: unknown): v is ThemeMode => v === "light" || v === "dark" || v === "system";

export function readThemeMode(): ThemeMode {
  try {
    const stored = localStorage.getItem(KEY);
    if (isMode(stored)) return stored;
  } catch { /* private mode */ }
  // Light by default, like the site; the public storefront keeps dark.
  return location.pathname.startsWith("/s/") ? "dark" : "light";
}

export function ThemeProvider({ children }: { children: React.ReactNode }) {
  const [mode, setModeState] = useState<ThemeMode>("dark");
  const [systemDark, setSystemDark] = useState(false);
  const theme: Theme = mode === "system" ? (systemDark ? "dark" : "light") : mode;
  // Until the stored choice is read, write nothing: the first effect run would
  // otherwise save the placeholder "dark" over the visitor's real preference.
  const [loaded, setLoaded] = useState(false);

  useEffect(() => {
    const query = window.matchMedia("(prefers-color-scheme: dark)");
    const follow = () => setSystemDark(query.matches);
    follow();
    query.addEventListener("change", follow);
    setModeState(readThemeMode());
    setLoaded(true);
    return () => query.removeEventListener("change", follow);
  }, []);

  useEffect(() => {
    if (!loaded) return;
    const root = document.documentElement;
    root.setAttribute("data-theme", theme);
    root.classList.remove("light", "dark");
    root.classList.add(theme);
  }, [theme, loaded]);

  // Stored at once, not in an effect: the preference sync reads it straight back.
  const setTheme = (t: ThemeMode) => {
    try { localStorage.setItem(KEY, t); } catch { /* private mode */ }
    setModeState(t);
  };
  const toggle = () => setTheme(theme === "dark" ? "light" : "dark");

  return (
    <ThemeContext.Provider value={{ theme, mode, toggle, setTheme }}>
      {children}
    </ThemeContext.Provider>
  );
}

export function useTheme() {
  return useContext(ThemeContext);
}

export function ThemeToggle({ className = "" }: { className?: string }) {
  const { theme, toggle } = useTheme();
  return (
    <button
      onClick={toggle}
      aria-label={theme === "dark" ? "Switch to light mode" : "Switch to dark mode"}
      className={`inline-flex h-9 w-9 items-center justify-center rounded-lg text-slate-400 transition-colors hover:bg-white/8 hover:text-white ${className}`}
    >
      {theme === "dark" ? <Sun size={16} /> : <Moon size={16} />}
    </button>
  );
}
