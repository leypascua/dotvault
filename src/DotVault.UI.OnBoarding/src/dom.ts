export function el<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  className?: string,
  text?: string
): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

export function clear(node: HTMLElement): void {
  while (node.firstChild) {
    node.removeChild(node.firstChild);
  }
}

export function createNotice(
  tone: 'is-info' | 'is-success' | 'is-warning' | 'is-danger',
  message: string
): HTMLDivElement {
  return el('div', `notification ${tone} is-light`, message);
}

export function createField(
  labelText: string,
  control: HTMLElement,
  helpText?: string
): HTMLDivElement {
  const field = el('div', 'field');
  const label = el('label', 'label', labelText);
  const ctrlWrap = el('div', 'control');
  ctrlWrap.appendChild(control);
  field.append(label, ctrlWrap);
  if (helpText) {
    field.appendChild(el('p', 'help', helpText));
  }
  return field;
}

export function createCopyBox(value: string): HTMLDivElement {
  const wrap = el('div', 'field has-addons dv-copy-box');
  const inputCtrl = el('div', 'control is-expanded');
  const input = el('input', 'input is-small dv-mono');
  input.type = 'text';
  input.readOnly = true;
  input.value = value;
  inputCtrl.appendChild(input);

  const btnCtrl = el('div', 'control');
  const btn = el('button', 'button is-small is-light', 'Copy');
  btn.type = 'button';
  btn.addEventListener('click', () => {
    void navigator.clipboard?.writeText(value);
    btn.textContent = 'Copied';
    setTimeout(() => {
      btn.textContent = 'Copy';
    }, 1500);
  });
  btnCtrl.appendChild(btn);

  wrap.append(inputCtrl, btnCtrl);
  return wrap;
}
