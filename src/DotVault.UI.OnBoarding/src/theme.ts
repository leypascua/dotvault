import { createIcon } from './icons';

export type ThemeMode = 'light' | 'dark';

const STORAGE_KEY = 'dotvault-onboarding-theme';

export function initTheme(toggleBtn: HTMLButtonElement | null): void {
  const initial = resolveInitialTheme();
  applyTheme(initial, toggleBtn);

  if (toggleBtn) {
    toggleBtn.addEventListener('click', () => {
      const current = document.documentElement.dataset.theme === 'dark' ? 'dark' : 'light';
      const next: ThemeMode = current === 'dark' ? 'light' : 'dark';
      saveTheme(next);
      applyTheme(next, toggleBtn);
    });
  }

  const media = window.matchMedia?.('(prefers-color-scheme: dark)');
  media?.addEventListener('change', (ev) => {
    if (readSavedTheme() === null) {
      applyTheme(ev.matches ? 'dark' : 'light', toggleBtn);
    }
  });
}

function resolveInitialTheme(): ThemeMode {
  const saved = readSavedTheme();
  if (saved) return saved;
  return window.matchMedia?.('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
}

function applyTheme(mode: ThemeMode, toggleBtn: HTMLButtonElement | null): void {
  document.documentElement.dataset.theme = mode;
  if (!toggleBtn) return;

  while (toggleBtn.firstChild) toggleBtn.removeChild(toggleBtn.firstChild);
  const nextLabel = mode === 'dark' ? 'Light' : 'Dark';
  const iconName = mode === 'dark' ? 'sun' : 'moon';
  toggleBtn.append(createIcon(iconName, 'dv-icon dv-icon-sm'), document.createTextNode(nextLabel));
  toggleBtn.setAttribute('aria-label', `Switch to ${nextLabel.toLowerCase()} theme`);
  toggleBtn.title = `Switch to ${nextLabel.toLowerCase()} theme`;
}

function readSavedTheme(): ThemeMode | null {
  try {
    const raw = window.localStorage.getItem(STORAGE_KEY);
    return raw === 'light' || raw === 'dark' ? raw : null;
  } catch {
    return null;
  }
}

function saveTheme(mode: ThemeMode): void {
  try {
    window.localStorage.setItem(STORAGE_KEY, mode);
  } catch {
    // Ignore storage failures in restricted browsing contexts.
  }
}
