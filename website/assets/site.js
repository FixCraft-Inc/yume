const repo = "FixCraft-Inc/yume";
const releaseApi = `https://api.github.com/repos/${repo}/releases/latest`;

// The page's language and the messages this script shows, from head.html.
const siteText = JSON.parse(document.getElementById("site-text")?.textContent || "{}");
const message = (id) => siteText[id] ?? "";

// The release workflow publishes these two artifacts with a .sha256 sidecar
// for each. Both artifacts, SHA256SUMS.txt and release-manifest.json require
// detached .sig files.
const assetMap = {
  "yume-linux-amd64": { bin: "yume-amd64-linux.tar.xz", component: "client" },
  "yumed-linux-amd64": { bin: "yumed-amd64-linux", component: "daemon" }
};

Object.values(assetMap).forEach((entry) => {
  entry.sha256 = `${entry.bin}.sha256`;
  entry.sig = `${entry.bin}.sig`;
});

const currentReleaseAssets = (data) => {
  if (data?.draft !== false || data.prerelease !== false || typeof data.tag_name !== "string" ||
      !/^v\d+\.\d+\.\d+$/.test(data.tag_name) || !Array.isArray(data.assets)) {
    return null;
  }
  const lookup = new Map();
  for (const asset of data.assets) {
    if (typeof asset?.name !== "string" || lookup.has(asset.name)) return null;
    lookup.set(asset.name, asset);
  }
  const required = [
    ...Object.values(assetMap).flatMap((entry) => [entry.bin, entry.sha256, entry.sig]),
    "SHA256SUMS.txt", "SHA256SUMS.txt.sig",
    "release-manifest.json", "release-manifest.json.sig"
  ];
  const assetBase = `https://github.com/${repo}/releases/download/${data.tag_name}/`;
  const complete = required.every((name) => {
    const asset = lookup.get(name);
    return asset?.state === "uploaded" && Number.isSafeInteger(asset.size) && asset.size > 0 &&
      asset.browser_download_url === assetBase + name;
  });
  return complete ? lookup : null;
};

const setText = (id, value) => {
  const el = document.getElementById(id);
  if (el) {
    el.textContent = value;
  }
};

const setAssetLinkElement = (el, url) => {
  if (!el) return;
  if (url) {
    el.href = url;
    el.setAttribute("target", "_blank");
    el.setAttribute("rel", "noopener");
    el.classList.remove("disabled");
    el.removeAttribute("aria-disabled");
    el.removeAttribute("tabindex");
  } else {
    el.removeAttribute("href");
    el.removeAttribute("target");
    el.removeAttribute("rel");
    el.classList.add("disabled");
    el.setAttribute("aria-disabled", "true");
    el.setAttribute("tabindex", "-1");
  }
};

const initDisabledLinks = () => {
  document.querySelectorAll('a[aria-disabled="true"]').forEach((el) => {
    setAssetLinkElement(el, null);
  });
};

const setLinks = (selector, url) => {
  document.querySelectorAll(selector).forEach((el) => setAssetLinkElement(el, url));
};

const formatDate = (iso) => {
  if (!iso) return message("js.release.pending");
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return message("js.release.pending");
  return d.toLocaleDateString(siteText.language, { year: "numeric", month: "short", day: "numeric" });
};

const HASH_COLLAPSED_LEN = 32;

const showHash = (node, text) => {
  const value = String(text ?? "");
  const canTruncate = /^[a-f0-9]+$/i.test(value) && value.length > HASH_COLLAPSED_LEN;

  node.dataset.fullHash = value;
  node.classList.remove("expanded");
  node.textContent = canTruncate ? value.slice(0, HASH_COLLAPSED_LEN) : value;

  if (!canTruncate) {
    node.classList.remove("truncated");
    node.style.cursor = "default";
    node.onclick = null;
    node.onkeydown = null;
    node.removeAttribute("role");
    node.removeAttribute("tabindex");
    node.removeAttribute("aria-expanded");
    return;
  }
  node.classList.add("truncated");
  node.style.cursor = "pointer";
  node.setAttribute("role", "button");
  node.setAttribute("tabindex", "0");
  node.setAttribute("aria-expanded", "false");
  const toggle = function () {
    const expanded = this.classList.toggle("expanded");
    this.setAttribute("aria-expanded", String(expanded));
    this.textContent = expanded
      ? this.dataset.fullHash
      : this.dataset.fullHash.slice(0, HASH_COLLAPSED_LEN);
  };
  node.onclick = function (event) {
    event.preventDefault();
    toggle.call(this);
  };
  node.onkeydown = function (event) {
    if (event.key === "Enter" || event.key === " ") {
      event.preventDefault();
      toggle.call(this);
    }
  };
};

const applyReleaseLinks = (assetLookup) => {
  Object.entries(assetMap).forEach(([key, values]) => {
    const binAsset = assetLookup.get(values.bin);
    const shaAsset = assetLookup.get(values.sha256);
    const sigAsset = assetLookup.get(values.sig);
    setLinks(`[data-download="${key}"]`, binAsset ? binAsset.browser_download_url : null);
    setLinks(`[data-asset="${key}.sha256"]`, shaAsset ? shaAsset.browser_download_url : null);
    setLinks(`[data-asset="${key}.sig"]`, sigAsset ? sigAsset.browser_download_url : null);
  });

  document.querySelectorAll("[data-asset-link]").forEach((el) => {
    const assetName = el.getAttribute("data-asset-link");
    const asset = assetName ? assetLookup.get(assetName) : null;
    setAssetLinkElement(el, asset ? asset.browser_download_url : null);
  });
};

const showReleaseStatus = (status) => {
  setText("release-date", status);
  document.querySelectorAll("[data-hash-file]").forEach((node) => showHash(node, status));
};

const loadRelease = async () => {
  let data;
  try {
    const response = await fetch(releaseApi, { headers: { Accept: "application/vnd.github+json" } });
    if (!response.ok) {
      showReleaseStatus(response.status === 404 ? message("js.release.none") : message("js.release.unavailable"));
      return;
    }
    data = await response.json();
  } catch (_err) {
    showReleaseStatus(message("js.release.unavailable"));
    return;
  }
  const lookup = currentReleaseAssets(data);
  if (!lookup) {
    showReleaseStatus(message("js.release.files"));
    return;
  }
  setText("release-version", data.name || data.tag_name);
  setText("release-date", formatDate(data.published_at));
  setText("release-assets", message("js.release.assets").replace("%1", lookup.size));
  setLinks("#release-link", `https://github.com/${repo}/releases/tag/${data.tag_name}`);
  applyReleaseLinks(lookup);
  showHashFiles(lookup);
};

// The release API states each file's digest. The .sha256 sidecars cannot be
// read here, because GitHub's download host allows no cross-origin request.
const showHashFiles = (assetLookup) => {
  document.querySelectorAll("[data-hash-file]").forEach((node) => {
    const asset = assetLookup.get(node.getAttribute("data-hash-file") || "");
    const digest = String(asset?.digest || "").match(/^sha256:([a-f0-9]{64})$/);
    showHash(node, digest ? digest[1] : message("js.digest.unavailable"));
  });
};

const THEME_KEY = "yume-theme";
const THEME_COLORS = { light: "#fffafd", dark: "#170f15" };

const effectiveTheme = () => {
  const forced = document.documentElement.dataset.theme;
  if (forced === "dark" || forced === "light") {
    return forced;
  }
  return "light";
};

const initThemeToggle = () => {
  const button = document.getElementById("theme-toggle");

  const sync = () => {
    const theme = effectiveTheme();
    // The authored meta tag carries the resolved colour, so an explicit
    // choice still reaches the browser chrome.
    document.querySelectorAll('meta[name="theme-color"]').forEach((meta) => {
      meta.setAttribute("content", THEME_COLORS[theme]);
    });
    if (!button) {
      return;
    }
    const next = theme === "dark" ? "light" : "dark";
    button.hidden = false;
    button.setAttribute("aria-pressed", String(theme === "dark"));
    const label = next === "dark" ? message("js.theme.dark") : message("js.theme.light");
    button.setAttribute("aria-label", label);
    button.title = label;
  };

  const applyTheme = (next) => {
    document.documentElement.dataset.theme = next;
    try {
      localStorage.setItem(THEME_KEY, next);
    } catch (_err) {
      // Storage is blocked, so the choice lasts for this page only.
    }
    sync();
  };

  button?.addEventListener("click", () => {
    const next = effectiveTheme() === "dark" ? "light" : "dark";
    const reduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    // Where the browser has view transitions, the whole page cross-fades
    // between palettes. Everywhere else this is the plain swap that shipped
    // before, so the toggle never depends on the API being present.
    if (reduced || typeof document.startViewTransition !== "function") {
      applyTheme(next);
      return;
    }
    document.startViewTransition(() => applyTheme(next));
  });

  sync();
};

const LANGUAGE_KEY = "yume-language";

// The list works as plain links. This remembers the choice for the home
// address and closes the list the way a menu is expected to close.
const initLanguagePicker = () => {
  const picker = document.getElementById("language-picker");
  if (!picker) {
    return;
  }
  picker.addEventListener("click", (event) => {
    const link = event.target.closest("[data-language]");
    if (!link) {
      return;
    }
    try {
      localStorage.setItem(LANGUAGE_KEY, link.dataset.language);
    } catch (_err) {
      // Storage is blocked, so the choice holds only while its address is open.
    }
    // The other language's page opens at the section being read.
    link.hash = window.location.hash;
  });
  document.addEventListener("click", (event) => {
    if (!picker.contains(event.target)) picker.open = false;
  });
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape" && picker.open) {
      picker.open = false;
      picker.querySelector("summary").focus();
    }
  });
};

const initNavScrollSpy = () => {
  const nav = document.querySelector(".section-nav");
  if (!nav) {
    return;
  }
  const links = Array.from(nav.querySelectorAll('a[href^="#"]'));
  const sections = links
    .map((link) => {
      const id = link.getAttribute("href")?.slice(1);
      const section = id ? document.getElementById(id) : null;
      return section ? { link, section } : null;
    })
    .filter(Boolean);

  if (!sections.length || !("IntersectionObserver" in window)) {
    return;
  }

  const setActive = (id) => {
    links.forEach((link) => {
      link.classList.toggle("active", (link.getAttribute("href") || "") === `#${id}`);
    });
  };

  const observer = new IntersectionObserver(
    (entries) => {
      const visible = entries
        .filter((entry) => entry.isIntersecting)
        .sort((a, b) => b.intersectionRatio - a.intersectionRatio);
      if (visible.length) {
        setActive(visible[0].target.id);
      }
    },
    { rootMargin: "-20% 0px -55% 0px", threshold: [0.1, 0.35, 0.6] }
  );

  sections.forEach(({ section }) => observer.observe(section));
};

const initScrollMorph = () => {
  const header = document.querySelector("[data-scroll-morph]");
  if (!header || window.matchMedia("(prefers-reduced-motion: reduce)").matches) {
    return;
  }

  const threshold = 80;
  let floating = false;
  let ticking = false;
  const update = () => {
    const next = window.scrollY > threshold;
    if (next !== floating) {
      floating = next;
      header.classList.toggle("is-floating", floating);
    }
  };

  window.addEventListener("scroll", () => {
    if (ticking) return;
    ticking = true;
    window.requestAnimationFrame(() => {
      update();
      ticking = false;
    });
  }, { passive: true });
  update();
};

const initScrollReveals = () => {
  const nodes = Array.from(document.querySelectorAll("[data-reveal]"));
  if (!nodes.length) return;

  const reduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  if (reduced || !("IntersectionObserver" in window)) {
    nodes.forEach((node) => node.classList.add("is-visible"));
    return;
  }

  document.documentElement.classList.add("motion-ready");
  const observer = new IntersectionObserver((entries) => {
    entries.forEach((entry) => {
      if (!entry.isIntersecting) return;
      entry.target.classList.add("is-visible");
      observer.unobserve(entry.target);
    });
  }, { rootMargin: "0px 0px -12%", threshold: 0.14 });

  nodes.forEach((node) => observer.observe(node));
};

const initDocToc = () => {
  const article = document.querySelector(".doc-article");
  const toc = document.getElementById("doc-toc-list");
  if (!article || !toc) return;

  const details = toc.closest(".doc-toc");
  if (window.matchMedia("(max-width: 920px)").matches) {
    details?.removeAttribute("open");
  }

  const headings = Array.from(article.querySelectorAll("h2, h3"));
  if (!headings.length) {
    details?.setAttribute("hidden", "");
    return;
  }

  const usedIds = new Set(Array.from(document.querySelectorAll("[id]"), (el) => el.id));
  headings.forEach((heading, index) => {
    if (!heading.id) {
      const base = heading.textContent
        .trim()
        .toLowerCase()
        .replace(/[^a-z0-9]+/g, "-")
        .replace(/^-|-$/g, "") || `section-${index + 1}`;
      let id = base;
      let suffix = 2;
      while (usedIds.has(id)) id = `${base}-${suffix++}`;
      heading.id = id;
      usedIds.add(id);
    }
    const link = document.createElement("a");
    link.href = `#${heading.id}`;
    link.dataset.level = heading.tagName.slice(1);
    link.textContent = heading.textContent;
    toc.appendChild(link);
  });
};

const initDiagramMotion = () => {
  const figures = Array.from(document.querySelectorAll(".diagram"));
  if (!figures.length || !("IntersectionObserver" in window)) {
    return;
  }

  // The packet travels by default, so a diagram is correct with this script
  // absent. All this does is stop the ones nobody is looking at.
  const observer = new IntersectionObserver((entries) => {
    entries.forEach((entry) => {
      entry.target.classList.toggle("is-offscreen", !entry.isIntersecting);
    });
  }, { rootMargin: "128px 0px" });

  figures.forEach((figure) => {
    figure.classList.add("is-offscreen");
    observer.observe(figure);
  });
};

// A figure's cards and its key name the same parts. Pointing at either one
// lights the pair and quietens the rest. The key is complete text without
// this script, so nothing is lost when it does not run.
const initDiagramKeys = () => {
  document.querySelectorAll(".diagram").forEach((figure) => {
    if (!figure.querySelector(".diagram-key")) {
      return;
    }
    const light = (id) => {
      figure.querySelectorAll(".is-active").forEach((part) => part.classList.remove("is-active"));
      figure.classList.toggle("has-active", Boolean(id));
      if (id) {
        figure.querySelectorAll(`[data-node="${CSS.escape(id)}"]`).forEach((part) => {
          part.classList.add("is-active");
        });
      }
    };
    figure.addEventListener("pointerover", (event) => {
      const part = event.target.closest("[data-node]");
      light(part && figure.contains(part) ? part.dataset.node : null);
    });
    figure.addEventListener("pointerleave", () => light(null));
  });
};

document.addEventListener("DOMContentLoaded", () => {
  initThemeToggle();
  initLanguagePicker();
  initDisabledLinks();
  initNavScrollSpy();
  initScrollMorph();
  initScrollReveals();
  initDiagramMotion();
  initDiagramKeys();
  initDocToc();
  if (document.getElementById("release-version")) {
    loadRelease();
  }
});
