rcmail.addEventListener('init', () => {
  const guide = document.querySelector('.mcp-guide');
  if (!guide) return;

  const tabs = guide.querySelectorAll('.mcp-tabs button');
  for (const tab of tabs) {
    tab.addEventListener('click', () => {
      for (const option of tabs) {
        option.setAttribute('aria-pressed', String(option === tab));
        document.getElementById(option.getAttribute('aria-controls')).hidden = option !== tab;
      }
    });
  }

  for (const button of guide.querySelectorAll('.mcp-copy')) {
    const label = button.textContent;
    const code = button.previousElementSibling;
    let timer;
    button.addEventListener('click', async () => {
      try {
        await navigator.clipboard.writeText(code.textContent);
        button.textContent = guide.dataset.copied;
      } catch {
        window.getSelection().selectAllChildren(code);
        button.textContent = guide.dataset.manual;
      }
      clearTimeout(timer);
      timer = setTimeout(() => { button.textContent = label; }, 2500);
    });
  }
});
