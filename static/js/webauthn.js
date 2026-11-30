/* Security keys (WebAuthn). CSP-safe: no inline script; buttons carry data attributes.
 * <button data-webauthn="register|verify" data-options-url=".." data-submit-url=".." data-next="..">
 */
(function () {
  "use strict";

  function b64urlToBuf(s) {
    s = s.replace(/-/g, "+").replace(/_/g, "/");
    while (s.length % 4) { s += "="; }
    var bin = atob(s), out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) { out[i] = bin.charCodeAt(i); }
    return out.buffer;
  }

  function bufToB64url(buf) {
    var bytes = new Uint8Array(buf), bin = "";
    for (var i = 0; i < bytes.length; i++) { bin += String.fromCharCode(bytes[i]); }
    return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  function csrf() {
    var m = document.cookie.match(/(?:^|;\s*)csrftoken=([^;]+)/);
    return m ? decodeURIComponent(m[1]) : "";
  }

  function credentialToJSON(cred) {
    var r = cred.response, out = {
      id: cred.id, rawId: bufToB64url(cred.rawId), type: cred.type,
      clientExtensionResults: cred.getClientExtensionResults ? cred.getClientExtensionResults() : {},
      response: { clientDataJSON: bufToB64url(r.clientDataJSON) }
    };
    if (r.attestationObject) {
      out.response.attestationObject = bufToB64url(r.attestationObject);
      out.response.transports = r.getTransports ? r.getTransports() : [];
    } else {
      out.response.authenticatorData = bufToB64url(r.authenticatorData);
      out.response.signature = bufToB64url(r.signature);
      out.response.userHandle = r.userHandle ? bufToB64url(r.userHandle) : null;
    }
    return out;
  }

  function status(btn, text) {
    var el = document.getElementById(btn.dataset.status || "webauthn-status");
    if (el) { el.textContent = text; }
  }

  function run(btn) {
    var mode = btn.dataset.webauthn;
    if (!window.PublicKeyCredential) { status(btn, "This browser does not support security keys."); return; }
    btn.disabled = true;
    status(btn, "Touch your security key…");
    fetch(btn.dataset.optionsUrl, { credentials: "same-origin" })
      .then(function (r) { if (!r.ok) { throw new Error("options"); } return r.json(); })
      .then(function (o) {
        o.challenge = b64urlToBuf(o.challenge);
        if (mode === "register") {
          o.user.id = b64urlToBuf(o.user.id);
          (o.excludeCredentials || []).forEach(function (c) { c.id = b64urlToBuf(c.id); });
          return navigator.credentials.create({ publicKey: o });
        }
        (o.allowCredentials || []).forEach(function (c) { c.id = b64urlToBuf(c.id); });
        return navigator.credentials.get({ publicKey: o });
      })
      .then(function (cred) {
        var body = { credential: credentialToJSON(cred) };
        var nameField = document.getElementById("key-name");
        if (nameField) { body.name = nameField.value; }
        return fetch(btn.dataset.submitUrl, {
          method: "POST", credentials: "same-origin",
          headers: { "Content-Type": "application/json", "X-CSRFToken": csrf() },
          body: JSON.stringify(body)
        });
      })
      .then(function (r) { return r.json().then(function (j) { return { ok: r.ok, body: j }; }); })
      .then(function (res) {
        if (!res.ok) { throw new Error(res.body.error || "failed"); }
        window.location.assign(btn.dataset.next || res.body.next || window.location.href);
      })
      .catch(function (e) {
        btn.disabled = false;
        status(btn, e && e.message && e.message !== "options" ? e.message : "Security key operation cancelled or failed.");
      });
  }

  document.addEventListener("click", function (e) {
    var btn = e.target.closest ? e.target.closest("[data-webauthn]") : null;
    if (btn) { e.preventDefault(); run(btn); }
  });
})();
