// Theme, filters, reading progress. No dependencies.
(() => {
  const root = document.documentElement;
  const KEY = "fnt-theme";

  // Resolve before first paint happened for the toggle label; the class is set inline in a
  // tiny head script for the same reason on later templates.
  const stored = localStorage.getItem(KEY);
  const theme = stored || (matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light");
  root.dataset.theme = theme;

  const toggle = document.querySelector("[data-theme-toggle]");
  const paint = () => { if (toggle) toggle.textContent = root.dataset.theme === "dark" ? "light" : "dark"; };
  paint();

  toggle?.addEventListener("click", () => {
    root.dataset.theme = root.dataset.theme === "dark" ? "light" : "dark";
    localStorage.setItem(KEY, root.dataset.theme);
    paint();
  });

  // Category filter. With data-limit, each view keeps only the newest N rows,
  // so the home page stays a preview and /ctf shows the archive.
  const wrap = document.querySelector("[data-rows]");
  const rows = wrap ? [...wrap.querySelectorAll("[data-cat]")] : [];
  const count = document.querySelector("[data-count]");
  const limit = Number(wrap?.dataset.limit || 0);
  document.querySelectorAll("[data-filter]").forEach(btn => {
    btn.addEventListener("click", () => {
      const f = btn.dataset.filter;
      document.querySelectorAll("[data-filter]").forEach(b => b.setAttribute("aria-pressed", String(b === btn)));
      const matching = rows.filter(r => f === "all" || r.dataset.cat === f);
      let shown = 0;
      rows.forEach(r => {
        const hit = (f === "all" || r.dataset.cat === f) && (!limit || shown < limit);
        r.hidden = !hit;
        if (hit) shown++;
      });
      if (count) {
        count.textContent = limit
          ? `${shown} of ${matching.length}`
          : `${matching.length} entr${matching.length === 1 ? "y" : "ies"}`;
      }
    });
  });

  // Reading progress + outline highlight
  const bar = document.querySelector(".progress");
  if (bar) {
    const set = () => {
      const h = document.documentElement;
      const max = h.scrollHeight - h.clientHeight;
      bar.style.transform = `scaleX(${max > 0 ? Math.min(1, h.scrollTop / max) : 0})`;
    };
    set();
    addEventListener("scroll", set, { passive: true });
    addEventListener("resize", set);
  }

  // active section = the last heading whose top has passed a third of the viewport
  const links = [...document.querySelectorAll(".spine a[href^='#']")];
  if (links.length) {
    const map = new Map(links.map(a => [a.getAttribute("href").slice(1), a]));
    const heads = [...map.keys()].map(id => document.getElementById(id)).filter(Boolean);
    let current = null;
    const mark = () => {
      const line = innerHeight * 0.33;
      let active = heads[0];
      for (const h of heads) if (h.getBoundingClientRect().top <= line) active = h;
      if (active === current) return;
      current = active;
      links.forEach(a => a.removeAttribute("aria-current"));
      if (active) map.get(active.id)?.setAttribute("aria-current", "true");
    };
    mark();
    addEventListener("scroll", mark, { passive: true });
    addEventListener("resize", mark);
  }
})();
