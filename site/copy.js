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
    ja: ["コピー", "コピーしました", "コピーできません"],
    "pt-BR": ["Copiar", "Copiado", "Falha ao copiar"]
  };
  const motionLabels = {
    en: "Play demo animation",
    "zh-CN": "播放演示动画",
    es: "Reproducir animación de demostración",
    fr: "Lire l’animation de démonstration",
    de: "Demo-Animation abspielen",
    ru: "Воспроизвести демонстрацию",
    ar: "تشغيل العرض المتحرك",
    ko: "데모 애니메이션 재생",
    ja: "デモアニメーションを再生",
    "pt-BR": "Reproduzir animação de demonstração"
  };
  const stillLabels = {
    en: "Show still image",
    "zh-CN": "显示静态画面",
    es: "Mostrar imagen fija",
    fr: "Afficher l’image fixe",
    de: "Standbild anzeigen",
    ru: "Показать статичное изображение",
    ar: "عرض صورة ثابتة",
    ko: "정지 이미지 표시",
    ja: "静止画を表示",
    "pt-BR": "Mostrar imagem estática"
  };
  const language = document.documentElement.lang;
  const text = labels[language] || labels.en;

  document.querySelectorAll(".motion-toggle").forEach((button) => {
    const image = button.parentElement.querySelector(".demo-visual");
    if (!image || window.matchMedia("(prefers-reduced-motion: reduce)").matches) return;
    button.textContent = motionLabels[language] || motionLabels.en;
    button.setAttribute("aria-live", "polite");
    button.hidden = false;
    button.addEventListener("click", () => {
      const playing = button.getAttribute("aria-pressed") === "true";
      image.src = playing ? image.dataset.still : image.dataset.animation;
      button.setAttribute("aria-pressed", String(!playing));
      button.textContent = playing ? (motionLabels[language] || motionLabels.en) : (stillLabels[language] || stillLabels.en);
    });
  });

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
    const status = document.createElement("span");
    status.className = "sr-only";
    status.setAttribute("role", "status");
    status.setAttribute("aria-atomic", "true");
    button.addEventListener("click", async () => {
      status.textContent = "";
      try {
        await copyText(code.innerText);
        button.textContent = text[1];
        status.textContent = text[1];
      } catch {
        button.textContent = text[2];
        status.textContent = text[2];
      }
      window.setTimeout(() => { button.textContent = text[0]; }, 1800);
    });
    label.append(button, status);
  }

  document.querySelectorAll(".code-block .code-title, .code-block > p, .manager-options h3").forEach((label) => {
    let next = label.nextElementSibling;
    while (next && next.tagName !== "PRE") next = next.nextElementSibling;
    addButton(label, next?.querySelector("code") || next);
  });
})();
