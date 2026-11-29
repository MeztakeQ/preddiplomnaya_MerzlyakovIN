/* Небольшие улучшения интерфейса. Все операции и проверки работают и без JavaScript. */
(() => {
  const root = document.documentElement;
  const button = document.querySelector('.theme-toggle');
  try {
    const theme = localStorage.getItem('archive-theme');
    if (theme === 'dark' || theme === 'light') root.dataset.theme = theme;
  } catch { /* Браузер может запретить локальное хранилище; светлая тема остаётся доступной. */ }
  button?.setAttribute('aria-pressed', String(root.dataset.theme === 'dark'));
  button?.addEventListener('click', () => {
    const theme = root.dataset.theme === 'dark' ? 'light' : 'dark';
    root.dataset.theme = theme;
    button.setAttribute('aria-pressed', String(theme === 'dark'));
    try { localStorage.setItem('archive-theme', theme); } catch {}
  });

  // Горячая клавиша не перехватывает ввод в формах и доступна только на странице поиска.
  document.addEventListener('keydown', event => {
    if (event.key !== '/' || event.ctrlKey || event.metaKey || event.altKey) return;
    if (/INPUT|TEXTAREA|SELECT/.test(event.target.tagName) || event.target.isContentEditable) return;
    const search = document.querySelector('#archive-search');
    if (search) { event.preventDefault(); search.focus(); }
  });

  document.querySelectorAll('input[type=file]').forEach(input => {
    if (!input.accept) input.accept = '.pdf,application/pdf';
    const note = document.createElement('span');
    note.className = 'file-selection';
    note.setAttribute('aria-live', 'polite');
    input.insertAdjacentElement('afterend', note);
    input.addEventListener('change', () => {
      const file = input.files[0];
      // textContent не позволяет имени файла превратиться в HTML.
      note.textContent = file ? `${file.name} · ${(file.size / 1048576).toFixed(2)} МБ` : '';
    });
  });

  // После валидной отправки блокируем повторный клик по тяжёлым операциям.
  document.querySelectorAll('button[data-busy]').forEach(action => {
    action.form?.addEventListener('submit', () => {
      action.dataset.originalText = action.textContent;
      action.textContent = action.dataset.busy;
      action.disabled = true;
    });
  });
  window.addEventListener('pageshow', () => {
    document.querySelectorAll('button[data-original-text]').forEach(action => {
      action.textContent = action.dataset.originalText;
      action.disabled = false;
    });
  });
})();

// Коды уже показаны один раз в ответе сервера; скачивание не обращается к внешним сервисам.
document.getElementById('download-recovery')?.addEventListener('click', () => {
  const content = document.getElementById('recovery-codes').textContent.trim();
  const blob = new Blob(['Электронный архив — одноразовые резервные коды 2FA\n\n' + content + '\n'], {type: 'text/plain;charset=utf-8'});
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = 'archive-recovery-codes.txt';
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
});
