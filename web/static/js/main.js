/* QuantumAudit client-side helpers (HNDL live preview & safe UX confirmations) */

document.addEventListener("DOMContentLoaded", () => {
  // Live HNDL Mosca X + Y > Z preview on asset forms and calculator
  const xInput = document.querySelector("[data-hndl-x]");
  const yInput = document.querySelector("[data-hndl-y]");
  const zInput = document.querySelector("[data-hndl-z]");
  const previewBox = document.querySelector("[data-hndl-preview]");

  function updateHndlPreview() {
    if (!xInput || !yInput || !zInput || !previewBox) return;
    const x = parseFloat(xInput.value);
    const y = parseFloat(yInput.value);
    const z = parseFloat(zInput.value);
    if (!Number.isFinite(x) || !Number.isFinite(y) || !Number.isFinite(z) || z <= 0) {
      previewBox.textContent = "Enter valid numeric values for X, Y, and Z (Z > 0) to preview Mosca's rule.";
      previewBox.className = "alert alert-info";
      return;
    }
    const combined = +(x + y).toFixed(2);
    const margin = +(z - combined).toFixed(2);
    const exceeded = combined > z;
    const verdict = exceeded
      ? "Planning threshold exceeded."
      : "Planning threshold not exceeded under these assumptions.";
    previewBox.textContent = `Mosca Check: ${x} + ${y} = ${combined} ${exceeded ? ">" : "<="} ${z} (margin ${margin >= 0 ? "+" : ""}${margin} yrs) — ${verdict}`;
    previewBox.className = exceeded ? "alert alert-warning" : "alert alert-success";
  }

  if (xInput && yInput && zInput && previewBox) {
    [xInput, yInput, zInput].forEach((el) => el.addEventListener("input", updateHndlPreview));
    updateHndlPreview();
  }

  // Disable scan button during active TLS scan request so duplicate scans are avoided
  document.querySelectorAll("form[data-scan-form]").forEach((form) => {
    form.addEventListener("submit", () => {
      const btn = form.querySelector("button[type='submit']");
      if (btn) {
        btn.disabled = true;
        btn.textContent = "Running TLS Scan...";
      }
    });
  });

  // Confirmation prompt for destructive delete actions
  document.querySelectorAll("form[data-confirm]").forEach((form) => {
    form.addEventListener("submit", (event) => {
      const msg = form.getAttribute("data-confirm") || "Are you sure?";
      if (!window.confirm(msg)) {
        event.preventDefault();
      }
    });
  });
});
