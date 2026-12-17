// Everything works without this file. It adds the outage switch on the home
// page and a filter for the knowledge base.
"use strict";

const chart = document.querySelector(".chart");
if (chart) {
  const row = chart.querySelector(".switch");
  const button = row.querySelector("button");
  const says = row.querySelector("[role=status]");
  const show = (dark) => {
    chart.dataset.dark = String(dark);
    button.setAttribute("aria-pressed", String(dark));
    says.textContent = dark
      ? "On. The first version runs aground at its first step."
      : "Off. Both versions arrive, so a test on this day tells you nothing.";
  };
  button.addEventListener("click", () => show(chart.dataset.dark !== "true"));
  row.hidden = false;
  show(true);
}

const tables = document.querySelectorAll("main table");
if (/\/kb\/(index\.html)?$/.test(location.pathname) && tables.length > 0) {
  const form = document.createElement("form");
  form.className = "filter";
  form.setAttribute("role", "search");
  const label = document.createElement("label");
  label.textContent = "Filter by service, operation or region";
  label.htmlFor = "filter";
  const input = document.createElement("input");
  input.type = "search";
  input.id = "filter";
  const count = document.createElement("p");
  count.setAttribute("role", "status");
  form.append(label, input, count);
  form.addEventListener("submit", (event) => event.preventDefault());
  document.querySelector("main .lede").after(form);

  const rows = [...document.querySelectorAll("main tbody tr")];
  input.addEventListener("input", () => {
    const words = input.value.toLowerCase().split(/\s+/).filter(Boolean);
    let shown = 0;
    for (const row of rows) {
      const text = row.textContent.toLowerCase();
      row.hidden = !words.every((word) => text.includes(word));
      if (!row.hidden) shown++;
    }
    count.textContent = words.length === 0 ? "" : `${shown} of ${rows.length} facts match`;
  });
}
