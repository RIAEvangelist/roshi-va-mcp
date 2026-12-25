(function () {
  "use strict";

  var SUPPORTED_LOCALES = ["en", "es", "zh-Hans", "hi", "ar", "pt", "fr", "ja", "ko", "de"];
  var LOCALE_LABELS = {
    "en": "English",
    "es": "Español",
    "zh-Hans": "简体中文",
    "hi": "हिन्दी",
    "ar": "العربية",
    "pt": "Português",
    "fr": "Français",
    "ja": "日本語",
    "ko": "한국어",
    "de": "Deutsch"
  };

  var I18N = {
    "en": {
      skip_to_main: "Skip to main content",
      nav_home: "Overview",
      nav_capabilities: "Capabilities",
      nav_security: "Security & Privacy",
      nav_setup: "Setup & CLI",
      nav_github: "GitHub",
      lang_label: "Language"
    },
    "es": {
      skip_to_main: "Ir al contenido principal",
      nav_home: "Resumen",
      nav_capabilities: "Capacidades",
      nav_security: "Seguridad y privacidad",
      nav_setup: "Instalación y CLI",
      nav_github: "GitHub",
      lang_label: "Idioma"
    },
    "zh-Hans": {
      skip_to_main: "跳至主要内容",
      nav_home: "概览",
      nav_capabilities: "功能",
      nav_security: "安全与隐私",
      nav_setup: "安装与 CLI",
      nav_github: "GitHub",
      lang_label: "语言"
    },
    "hi": {
      skip_to_main: "मुख्य सामग्री पर जाएं",
      nav_home: "सारांश",
      nav_capabilities: "क्षमताएं",
      nav_security: "सुरक्षा और गोपनीयता",
      nav_setup: "सेटअप और CLI",
      nav_github: "GitHub",
      lang_label: "भाषा"
    },
    "ar": {
      skip_to_main: "انتقل إلى المحتوى الرئيسي",
      nav_home: "نظرة عامة",
      nav_capabilities: "القدرات",
      nav_security: "الأمان والخصوصية",
      nav_setup: "التثبيت و CLI",
      nav_github: "GitHub",
      lang_label: "اللغة"
    },
    "pt": {
      skip_to_main: "Ir para o conteúdo principal",
      nav_home: "Visão geral",
      nav_capabilities: "Recursos",
      nav_security: "Segurança e privacidade",
      nav_setup: "Instalação e CLI",
      nav_github: "GitHub",
      lang_label: "Idioma"
    },
    "fr": {
      skip_to_main: "Aller au contenu principal",
      nav_home: "Aperçu",
      nav_capabilities: "Capacités",
      nav_security: "Sécurité et confidentialité",
      nav_setup: "Installation et CLI",
      nav_github: "GitHub",
      lang_label: "Langue"
    },
    "ja": {
      skip_to_main: "メインコンテンツへスキップ",
      nav_home: "概要",
      nav_capabilities: "機能",
      nav_security: "セキュリティとプライバシー",
      nav_setup: "セットアップ & CLI",
      nav_github: "GitHub",
      lang_label: "言語"
    },
    "ko": {
      skip_to_main: "본문으로 건너뛰기",
      nav_home: "개요",
      nav_capabilities: "기능",
      nav_security: "보안 및 개인정보",
      nav_setup: "설치 및 CLI",
      nav_github: "GitHub",
      lang_label: "언어"
    },
    "de": {
      skip_to_main: "Zum Hauptinhalt springen",
      nav_home: "Überblick",
      nav_capabilities: "Funktionen",
      nav_security: "Sicherheit & Datenschutz",
      nav_setup: "Einrichtung & CLI",
      nav_github: "GitHub",
      lang_label: "Sprache"
    }
  };

  function normalizeTag(raw) {
    if (!raw || typeof raw !== "string") return null;
    var trimmed = raw.trim();
    if (!trimmed) return null;
    if (I18N[trimmed]) return trimmed;
    var lower = trimmed.toLowerCase();
    for (var i = 0; i < SUPPORTED_LOCALES.length; i++) {
      if (SUPPORTED_LOCALES[i].toLowerCase() === lower) return SUPPORTED_LOCALES[i];
    }
    try {
      if (typeof Intl !== "undefined" && typeof Intl.Locale === "function") {
        var loc = new Intl.Locale(trimmed);
        var base = (loc.language || "").toLowerCase();
        var script = (loc.script || "").toLowerCase();
        var region = (loc.region || "").toUpperCase();
        if (base === "zh") {
          if (script === "hant" || region === "TW" || region === "HK" || region === "MO") {
            return "zh-Hans";
          }
          return "zh-Hans";
        }
        if (I18N[base]) return base;
      }
    } catch (_) {}
    var prefix = lower.split(/[-_]/)[0];
    if (prefix === "zh") return "zh-Hans";
    if (I18N[prefix]) return prefix;
    return null;
  }

  function getQueryLang() {
    try {
      var q = (window.location && window.location.search) || "";
      var m = q.match(/[?&]lang=([^&]+)/);
      if (m && m[1]) return normalizeTag(decodeURIComponent(m[1]));
    } catch (_) {}
    return null;
  }

  function getStoredLang() {
    try {
      return normalizeTag(window.localStorage.getItem("roshi_va_site_lang"));
    } catch (_) {
      return null;
    }
  }

  function resolveLocale(candidates) {
    var list = candidates || (typeof navigator !== "undefined" ? (navigator.languages && navigator.languages.length ? navigator.languages : [navigator.language]) : ["en"]);
    if (!list) return "en";
    for (var i = 0; i < list.length; i++) {
      var matched = normalizeTag(list[i]);
      if (matched) return matched;
    }
    return "en";
  }

  function applyLocale(locale, persist) {
    var code = normalizeTag(locale) || "en";
    var dict = I18N[code] || I18N.en;
    document.documentElement.lang = code;
    document.documentElement.dir = code === "ar" ? "rtl" : "ltr";

    var nodes = document.querySelectorAll("[data-i18n]");
    for (var i = 0; i < nodes.length; i++) {
      var key = nodes[i].getAttribute("data-i18n");
      if (key && dict[key]) {
        nodes[i].textContent = dict[key];
      }
    }

    var sel = document.getElementById("site-lang-select");
    if (sel) {
      sel.value = code;
      if (dict.lang_label) sel.setAttribute("aria-label", dict.lang_label);
    }

    if (persist) {
      try {
        window.localStorage.setItem("roshi_va_site_lang", code);
      } catch (_) {}
    }
    return code;
  }

  function populateSwitcher() {
    var sel = document.getElementById("site-lang-select");
    if (!sel) return;
    while (sel.firstChild) {
      sel.removeChild(sel.firstChild);
    }
    for (var i = 0; i < SUPPORTED_LOCALES.length; i++) {
      var code = SUPPORTED_LOCALES[i];
      var opt = document.createElement("option");
      opt.value = code;
      opt.textContent = LOCALE_LABELS[code] || code;
      sel.appendChild(opt);
    }
    sel.addEventListener("change", function () {
      applyLocale(sel.value, true);
    });
  }

  function init() {
    populateSwitcher();
    var initial = getQueryLang() || getStoredLang() || resolveLocale();
    applyLocale(initial, false);
  }

  if (typeof window !== "undefined") {
    window.RoshiVaSiteI18n = {
      locales: SUPPORTED_LOCALES.slice(),
      resolveLocale: resolveLocale,
      applyLocale: applyLocale,
      normalizeTag: normalizeTag
    };
  }

  if (typeof document !== "undefined" && document.addEventListener) {
    if (document.readyState === "loading") {
      document.addEventListener("DOMContentLoaded", init);
    } else {
      init();
    }
  }
})();
