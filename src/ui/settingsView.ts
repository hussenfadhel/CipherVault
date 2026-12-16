import { ALGORITHM_IDS, type AlgorithmChoice, PADDING_IDS, type PaddingId, PRESET_IDS, type PresetId } from '../crypto';
import { ALGORITHM_INFO, PADDING_INFO, PRESET_INFO } from './algorithms';
import { $, confirmAction, toast } from './dom';
import { getSettings, onSettingsChange, resetSettings, type Settings, updateSettings } from './settings';

export function initSettingsView(): void {
  const theme = $<HTMLSelectElement>('set-theme');
  const alg = $<HTMLSelectElement>('set-alg');
  const padding = $<HTMLSelectElement>('set-padding');
  const presetBox = $('set-preset');
  const clip = $<HTMLSelectElement>('set-clip');
  const hide = $<HTMLSelectElement>('set-hide');
  const weak = $<HTMLInputElement>('set-weak');
  const clearPass = $<HTMLInputElement>('set-clearpass');
  const blur = $<HTMLInputElement>('set-blur');

  for (const id of ['random', ...ALGORITHM_IDS] as AlgorithmChoice[]) alg.add(new Option(ALGORITHM_INFO[id].name, id));
  for (const id of PADDING_IDS) padding.add(new Option(PADDING_INFO[id], id));
  for (const id of PRESET_IDS) {
    const label = document.createElement('label');
    const input = document.createElement('input');
    input.type = 'radio';
    input.name = 'preset';
    input.value = id;
    const body = document.createElement('span');
    const name = document.createElement('strong');
    name.textContent = PRESET_INFO[id].name;
    body.append(name);
    if (id === 'standard') {
      const em = document.createElement('em');
      em.textContent = 'recommended';
      body.append(' ', em);
    }
    const detail = document.createElement('small');
    detail.textContent = PRESET_INFO[id].detail;
    body.append(detail);
    label.append(input, body);
    presetBox.append(label);
    input.addEventListener('change', () => input.checked && updateSettings({ preset: id as PresetId }));
  }
  const presets = presetBox.querySelectorAll<HTMLInputElement>('input[name="preset"]');

  const render = (s: Settings) => {
    theme.value = s.theme;
    alg.value = s.algorithm;
    padding.value = s.padding;
    clip.value = String(s.clipboardClearSec);
    hide.value = String(s.autoHideSec);
    weak.checked = s.blockWeakPassphrases;
    clearPass.checked = s.clearPassphraseAfterUse;
    blur.checked = s.clearWhenHidden;
    presets.forEach((r) => (r.checked = r.value === s.preset));
  };

  theme.addEventListener('change', () => updateSettings({ theme: theme.value as Settings['theme'] }));
  alg.addEventListener('change', () => updateSettings({ algorithm: alg.value as AlgorithmChoice }));
  padding.addEventListener('change', () => updateSettings({ padding: padding.value as PaddingId }));
  clip.addEventListener('change', () => updateSettings({ clipboardClearSec: Number(clip.value) }));
  hide.addEventListener('change', () => updateSettings({ autoHideSec: Number(hide.value) }));
  clearPass.addEventListener('change', () => updateSettings({ clearPassphraseAfterUse: clearPass.checked }));
  blur.addEventListener('change', () => updateSettings({ clearWhenHidden: blur.checked }));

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
