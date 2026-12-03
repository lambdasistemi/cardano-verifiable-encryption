/* Draw every Mermaid fence in the page, in the palette the reader selected,
   and draw them again when the palette changes. Without the Mermaid library
   (offline, blocked) the fences stay as readable source text. */
(() => {
  const root = document.documentElement;
  const palette = () => root.dataset.verifiableEncryptionPalette === 'dark' ? 'dark' : 'default';
  const fences = [];
  let drawn;
  const draw = async () => {
    if (!window.mermaid || !fences.length) return;
    const theme = palette();
    if (theme === drawn) return;
    drawn = theme;
    window.mermaid.initialize({
      startOnLoad: false,
      theme,
      securityLevel: 'strict',
      sequence: { useMaxWidth: true, wrap: true },
    });
    for (const fence of fences) {
      fence.node.removeAttribute('data-processed');
      fence.node.textContent = fence.source;
    }
    try {
      await window.mermaid.run({ nodes: fences.map(fence => fence.node) });
    } catch (error) {
      console.error('A diagram could not be drawn', error);
    }
  };
  const start = () => {
    document.querySelectorAll('pre.mermaid').forEach(node => {
      fences.push({ node, source: node.textContent });
    });
    draw();
    new MutationObserver(draw).observe(root, {
      attributes: true,
      attributeFilter: ['data-verifiable-encryption-palette'],
    });
  };
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', start);
  else start();
})();
