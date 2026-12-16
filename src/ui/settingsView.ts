import type { PresetId } from '../crypto';
import { $, confirmAction, toast } from './dom';
import { getSettings, onSettingsChange, resetSettings, type Settings, updateSettings } from './settings';

export function initSettingsView(): void {
  const theme = $<HTMLSelectElement>('set-theme');
  const clip = $<HTMLSelectElement>('set-clip');
  const hide = $<HTMLSelectElement>('set-hide');
  const weak = $<HTMLInputElement>('set-weak');
  const clearPass = $<HTMLInputElement>('set-clearpass');
  const blur = $<HTMLInputElement>('set-blur');
  const presets = document.querySelectorAll<HTMLInputElement>('input[name="preset"]');

  const render = (s: Settings) => {
    theme.value = s.theme;
    clip.value = String(s.clipboardClearSec);
    hide.value = String(s.autoHideSec);
    weak.checked = s.blockWeakPassphrases;
    clearPass.checked = s.clearPassphraseAfterUse;
    blur.checked = s.clearWhenHidden;
    presets.forEach((r) => (r.checked = r.value === s.preset));
  };

  theme.addEventListener('change', () => updateSettings({ theme: theme.value as Settings['theme'] }));
  clip.addEventListener('change', () => updateSettings({ clipboardClearSec: Number(clip.value) }));
  hide.addEventListener('change', () => updateSettings({ autoHideSec: Number(hide.value) }));
  clearPass.addEventListener('change', () => updateSettings({ clearPassphraseAfterUse: clearPass.checked }));
  blur.addEventListener('change', () => updateSettings({ clearWhenHidden: blur.checked }));
  presets.forEach((r) => r.addEventListener('change', () => r.checked && updateSettings({ preset: r.value as PresetId })));

  weak.addEventListener('change', async () => {
    if (!weak.checked) {
      const ok = await confirmAction(
        'Weak passphrases can be guessed. Anyone who obtains your encrypted message could then read it. Allow weak passphrases anyway?',
        'Allow',
      );
      if (!ok) {
        weak.checked = true;
        return;
      }
    }
    updateSettings({ blockWeakPassphrases: weak.checked });
  });

  $('set-reset').addEventListener('click', async () => {
    if (await confirmAction('Restore all settings to their defaults?', 'Reset')) {
      resetSettings();
      toast('Settings restored to defaults.', 'success');
    }
  });

  onSettingsChange(render);
  render(getSettings());
}
