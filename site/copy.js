(() => {
  const labels = {
    en: ["Copy", "Copied", "Copy failed"],
    "zh-CN": ["复制", "已复制", "复制失败"],
    es: ["Copiar", "Copiado", "No se pudo copiar"],
    fr: ["Copier", "Copié", "Échec de copie"],
    de: ["Kopieren", "Kopiert", "Kopieren fehlgeschlagen"],
    ru: ["Копировать", "Скопировано", "Не удалось скопировать"],
    ar: ["نسخ", "تم النسخ", "تعذر النسخ"],
    ko: ["복사", "복사됨", "복사 실패"],
    ja: ["コピー", "コピーしました", "コピーできません"]
  };
  const language = document.documentElement.lang;
  const text = labels[language] || labels.en;

  function copyText(value) {
    if (navigator.clipboard && window.isSecureContext) {
      return navigator.clipboard.writeText(value).catch(() => fallbackCopy(value));
    }
    return fallbackCopy(value);
  }

  function fallbackCopy(value) {
    const temporary = document.createElement("textarea");
    temporary.value = value;
    temporary.setAttribute("readonly", "");
    temporary.style.position = "fixed";
    temporary.style.opacity = "0";
    document.body.append(temporary);
    temporary.select();
    const copied = document.execCommand("copy");
    temporary.remove();
    if (!copied) return Promise.reject(new Error("Clipboard copy failed"));
    return Promise.resolve();
  }

  function addButton(label, code) {
    if (!code) return;
    const button = document.createElement("button");
    button.className = "copy-button";
    button.type = "button";
    button.textContent = text[0];
    button.setAttribute("aria-label", `${text[0]}: ${code.innerText.split("\n")[0]}`);
    button.addEventListener("click", async () => {
      try {
        await copyText(code.innerText);
        button.textContent = text[1];
      } catch {
        button.textContent = text[2];
      }
      window.setTimeout(() => { button.textContent = text[0]; }, 1800);
    });
    label.append(button);
  }

  document.querySelectorAll(".code-block .code-title, .code-block > p, .manager-options h3").forEach((label) => {
    let next = label.nextElementSibling;
    while (next && next.tagName !== "PRE") next = next.nextElementSibling;
    addButton(label, next?.querySelector("code") || next);
  });
})();
