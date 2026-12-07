// SPDX-License-Identifier: AGPL-3.0-or-later
// Settings page: posts the chosen theme as JSON (through nebulaWebAuthn.post,
// so the security middleware's Origin check holds) and reloads so the new
// theme applies. The "Add a security key" panel runs the existing /setup
// registration flow while logged in: the one-time code comes from the
// executor host, and when keys are registered already the browser asks a
// confirming key. Removing a key and TOTP setup and removal stay CLI-only;
// the page only shows the exact commands.
(function () {
  'use strict';

  var form = document.getElementById('appearance-form');
  if (form) {
    form.addEventListener('submit', function (e) {
      e.preventDefault();
      var checked = form.querySelector('input[name="theme"]:checked');
      if (!checked || typeof nebulaWebAuthn === 'undefined') return;
      var btn = document.getElementById('appearance-submit');
      if (btn) btn.disabled = true;
      nebulaWebAuthn
        .post('/settings/appearance', { theme: checked.value })
        .then(function () {
          window.location.reload();
        })
        .catch(function () {
          if (btn) btn.disabled = false;
        });
    });
  }

  var keyForm = document.getElementById('key-form');
  if (!keyForm) return;

  var label = document.getElementById('key-label');
  var codeCmd = document.getElementById('key-code-cmd');
  var message = document.getElementById('key-message');

  // The label travels with the one-time code: the admin sets it on the
  // executor host, so the panel composes the exact command to run there.
  // The limits mirror the setup label: at most 200 printable characters,
  // and no characters that would break the shell command.
  function labelProblem(l) {
    if (l.length > 200) return 'Label longer than 200 characters.';
    for (var i = 0; i < l.length; i++) {
      var c = l.charCodeAt(i);
      if (c < 0x20 || c === 0x7f) return 'Label contains a non-printable character.';
    }
    if (/[\"$\\`]/.test(l)) return 'Label must not contain " $ \\ or `.';
    return null;
  }

  label.addEventListener('input', function () {
    var l = label.value.trim();
    var problem = labelProblem(l);
    if (problem) {
      codeCmd.textContent = problem;
      return;
    }
    codeCmd.textContent = l
      ? 'On the Nebula machine: nebula webauthn code --label "' + l + '"'
      : 'On the Nebula machine: nebula webauthn code';
  });

  keyForm.addEventListener('submit', function (e) {
    e.preventDefault();
    if (typeof nebulaWebAuthn === 'undefined') return;
    var btn = document.getElementById('key-submit');
    var code = document.getElementById('key-code').value.trim();
    btn.disabled = true;
    nebulaWebAuthn
      .register(code, message)
      .then(function (done) {
        if (done.recovery_confirmation_required) {
          message.textContent =
            'Security key registered. To end the recovery, confirm it on the executor host: nebula totp finish-recovery';
        } else {
          window.location.reload();
        }
      })
      .catch(function (err) {
        if (err.name === 'NotAllowedError') message.textContent = 'Cancelled or timed out.';
        else if (err.name === 'InvalidStateError') message.textContent = 'This security key is already registered.';
        else message.textContent = err.message || 'Registration failed.';
        message.classList.add('message--error');
        btn.disabled = false;
      });
  });
})();

// Ops-Agent (ADR 0016 D12). "Vom Vuln-Agenten kopieren" fills only the URL
// and model fields from the data attributes the server rendered; it saves
// nothing. A change is posted to /settings/ops-agent/begin, signed with the
// security key and committed through /settings/ops-agent/commit. A changed
// base URL needs the confirmation box (the server enforces it too). Server
// text is shown with textContent only.
(function () {
  'use strict';

  var copy = document.getElementById('ops-agent-copy');
  if (copy) {
    copy.addEventListener('click', function () {
      document.getElementById('ops-agent-url').value = copy.dataset.copyUrl || '';
      document.getElementById('ops-agent-model').value = copy.dataset.copyModel || '';
    });
  }

  var form = document.getElementById('ops-agent-form');
  var btn = document.getElementById('ops-agent-submit');
  if (!form || !btn || typeof nebulaWebAuthn === 'undefined') return;
  var w = nebulaWebAuthn;
  var message = document.getElementById('ops-agent-message');

  function show(text, isError) {
    message.textContent = text;
    message.classList.toggle('message--error', !!isError);
  }

  form.addEventListener('submit', function (e) {
    e.preventDefault();
    var body = {
      enabled: document.getElementById('ops-agent-enabled').checked,
      base_url: document.getElementById('ops-agent-url').value.trim(),
      model: document.getElementById('ops-agent-model').value.trim(),
      allow_plain_http: document.getElementById('ops-agent-plain').checked,
      data_class: document.getElementById('ops-agent-data-class').value,
      language: document.getElementById('ops-agent-language').value,
      // The server rejects '\r'; send textarea line breaks as '\n'.
      operator_instructions: document.getElementById('ops-agent-instructions').value.replace(/\r\n?/g, '\n'),
      base_version: Number(form.dataset.version),
      confirm_url_change: document.getElementById('ops-agent-confirm-url').checked,
    };
    if (body.base_url !== form.dataset.url && !body.confirm_url_change) {
      show('Changing the base URL is security-relevant: tick the confirmation box first.', true);
      return;
    }
    btn.disabled = true;
    w.post('/settings/ops-agent/begin', body)
      .then(function (begin) {
        show('Touch your security key…', false);
        return navigator.credentials.get(w.requestOptions(begin.options)).then(function (cred) {
          return w.post('/settings/ops-agent/commit', { id: begin.id, assertion: w.assertionJSON(cred) });
        });
      })
      .then(function () {
        show('Saved.', false);
        window.location.reload();
      })
      .catch(function (err) {
        show(err.name === 'NotAllowedError' ? 'Cancelled or timed out.' : (err.message || 'The change failed.'), true);
        btn.disabled = false;
      });
  });
})();

// Vulnerability agent – LLM (ADR 0011 amendment 1): the maintainer's
// change is posted to /settings/vuln-agent/begin, the returned challenge
// is signed with the security key and the assertion committed. A changed
// LLM URL needs the confirmation box (the server enforces it). Server text
// is shown with textContent only.
(function () {
  'use strict';

  var form = document.getElementById('vuln-agent-form');
  var btn = document.getElementById('vuln-agent-submit');
  if (!form || !btn || typeof nebulaWebAuthn === 'undefined') return;
  var w = nebulaWebAuthn;
  var message = document.getElementById('vuln-agent-message');

  function show(text, isError) {
    message.textContent = text;
    message.classList.toggle('message--error', !!isError);
  }

  form.addEventListener('submit', function (e) {
    e.preventDefault();
    var body = {
      llm_enabled: document.getElementById('vuln-agent-enabled').checked,
      llm_base_url: document.getElementById('vuln-agent-url').value.trim(),
      llm_model: document.getElementById('vuln-agent-model').value.trim(),
      language: document.getElementById('vuln-agent-language').value,
      // The server rejects '\r'; send textarea line breaks as '\n'.
      operator_instructions: document.getElementById('vuln-agent-operator').value.replace(/\r\n?/g, '\n'),
      base_version: Number(form.dataset.version),
      confirm_url_change: document.getElementById('vuln-agent-confirm-url').checked,
    };
    if (body.llm_base_url !== form.dataset.url && !body.confirm_url_change) {
      show('Changing the LLM URL is security-relevant: tick the confirmation box first.', true);
      return;
    }
    btn.disabled = true;
    w.post('/settings/vuln-agent/begin', body)
      .then(function (begin) {
        show('Touch your security key…', false);
        return navigator.credentials.get(w.requestOptions(begin.options)).then(function (cred) {
          return w.post('/settings/vuln-agent/commit', { id: begin.id, assertion: w.assertionJSON(cred) });
        });
      })
      .then(function () {
        show('Saved.', false);
        window.location.reload();
      })
      .catch(function (err) {
        show(err.name === 'NotAllowedError' ? 'Cancelled or timed out.' : (err.message || 'The change failed.'), true);
        btn.disabled = false;
      });
  });
})();

// Help assistant – LLM (ADR 0014 row AS-08). "Vom Schwachstellen-Agenten
// übernehmen / Copy from vulnerability agent" GETs the URL and model from
// /settings/assistant/copy (CopyFromVulnAgent server-side: neither enable
// switch and no credential is ever part of it) and fills only those two
// fields; it saves nothing. The change is posted to /settings/assistant/begin, signed
// with a fresh WebAuthn assertion and committed through
// /settings/assistant/commit. A changed LLM URL needs the confirmation box
// (the server enforces it too). The credential field always starts empty
// and is posted as the name the admin typed. Server text is shown with
// textContent only.
(function () {
  'use strict';

  var copy = document.getElementById('assistant-copy');
  var form = document.getElementById('assistant-form');
  var message = document.getElementById('assistant-message');

  if (copy && form) {
    copy.addEventListener('click', function () {
      // The server answers the vulnerability agent's URL and model only.
      fetch(copy.dataset.copyPath, { credentials: 'same-origin', headers: { Accept: 'application/json' } })
        .then(function (res) {
          if (!res.ok) throw new Error('The vulnerability agent settings could not be copied.');
          return res.json();
        })
        .then(function (v) {
          document.getElementById('assistant-url').value = v.url || '';
          document.getElementById('assistant-model').value = v.model || '';
          message.textContent = 'Copied the URL and model. Save with a security key to apply them.';
          message.classList.remove('message--error');
        })
        .catch(function (err) {
          message.textContent = err.message || 'The vulnerability agent settings could not be copied.';
          message.classList.add('message--error');
        });
    });
  }


  var btn = document.getElementById('assistant-submit');
  if (!form || !btn || typeof nebulaWebAuthn === 'undefined') return;
  var w = nebulaWebAuthn;
  var clearCredential = document.getElementById('assistant-clear-credential');

  function show(text, isError) {
    message.textContent = text;
    message.classList.toggle('message--error', !!isError);
  }

  form.addEventListener('submit', function (e) {
    e.preventDefault();
    // The server bounds the list (at most 4, at most 43 bytes each) and
    // rejects duplicates and contained prefixes; the client only splits.
    var sources = document
      .getElementById('assistant-sources')
      .value.split('\n')
      .map(function (s) { return s.trim(); })
      .filter(function (s) { return s.length > 0; });
    var body = {
      enabled: document.getElementById('assistant-enabled').checked,
      url: document.getElementById('assistant-url').value.trim(),
      model: document.getElementById('assistant-model').value.trim(),
      // An empty name keeps the stored reference; the remove box is the
      // only way to clear it (the server rejects both at once).
      credential_ref: document.getElementById('assistant-credential').value.trim(),
      clear_credential: clearCredential ? clearCredential.checked : false,
      allow_plain_http: document.getElementById('assistant-plain').checked,
      source_addresses: sources,
      confirm_url_change: document.getElementById('assistant-confirm-url').checked,
    };
    if (body.url !== form.dataset.url && !body.confirm_url_change) {
      show('Changing the LLM URL is security-relevant: tick the confirmation box first.', true);
      return;
    }
    btn.disabled = true;
    w.post('/settings/assistant/begin', body)
      .then(function (begin) {
        show('Touch your security key…', false);
        return navigator.credentials.get(w.requestOptions(begin.options)).then(function (cred) {
          return w.post('/settings/assistant/commit', { id: begin.id, assertion: w.assertionJSON(cred) });
        });
      })
      .then(function () {
        show('Saved.', false);
        window.location.reload();
      })
      .catch(function (err) {
        show(err.name === 'NotAllowedError' ? 'Cancelled or timed out.' : (err.message || 'The change failed.'), true);
        btn.disabled = false;
      });
  });
})();
