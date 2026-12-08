// SPDX-License-Identifier: AGPL-3.0-or-later

// The Help tab of the Assistant panel (ADR 0014 AS-10): the Copy buttons of
// the answer and the display of error texts. The script is part of the
// panel fragment, so it is fetched only when the panel is opened. It holds
// no model text: the answer is already escaped by the server, and Copy
// reads the text of the command's <pre> exactly as it is shown.
(function () {
  'use strict';

  if (window.nosAssistantHelp) {
    return;
  }
  window.nosAssistantHelp = true;

  // Copy writes the shown command to the clipboard. A disabled button (a
  // red flag) does nothing; the server disables it, this is not trusted.
  document.addEventListener('click', function (event) {
    var target = event.target;
    if (!(target instanceof Element)) {
      return;
    }
    var button = target.closest('[data-assistant-copy]');
    if (!button || button.disabled) {
      return;
    }
    var block = button.closest('.assistant-command');
    var pre = block ? block.querySelector('pre') : null;
    if (!pre || !navigator.clipboard) {
      return;
    }
    navigator.clipboard.writeText(pre.textContent).then(
      function () { button.textContent = 'Copied / Kopiert'; },
      function () { button.textContent = 'Copy failed / Kopieren fehlgeschlagen'; }
    );
  });

  // The answer area shows the fixed error texts of the server, which come
  // with error status codes. htmx does not swap error responses by default;
  // this one is allowed to, so the user sees the text in place of the
  // answer.
  document.addEventListener('htmx:beforeSwap', function (event) {
    var detail = event.detail;
    if (detail && detail.target && detail.target.id === 'assistant-answer') {
      detail.shouldSwap = true;
      detail.isError = false;
    }
  });
})();
