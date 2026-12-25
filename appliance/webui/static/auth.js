// Page Authentification : onglet courant visible sur petit écran, boutons « Copier » (affichés seulement si le script tourne).
document.addEventListener('DOMContentLoaded', () => {
  const current = document.querySelector('.tabs a.active');
  if (current && current.parentElement.scrollWidth > current.parentElement.clientWidth) {      // petit écran : onglet courant visible
    current.parentElement.scrollLeft = current.offsetLeft - current.parentElement.offsetLeft - 24;
  }
  const copy = async (text, node) => {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch (error) {                                   // presse-papiers refusé : sélectionne le texte, copie à l'ancienne
      const range = document.createRange();
      range.selectNodeContents(node);
      const selection = window.getSelection();
      selection.removeAllRanges();
      selection.addRange(range);
      return document.execCommand('copy');
    }
  };
  document.querySelectorAll('[data-copy]').forEach((button) => {
    const source = document.getElementById(button.dataset.copy);
    const label = button.querySelector('span');
    if (!source || !label) return;
    const initial = label.textContent;
    label.setAttribute('aria-live', 'polite');
    button.hidden = false;
    button.addEventListener('click', async () => {
      label.textContent = await copy(source.textContent.trim(), source) ? 'Copié' : 'Texte sélectionné : Ctrl+C';
      setTimeout(() => { label.textContent = initial; }, 2500);
    });
  });
});
