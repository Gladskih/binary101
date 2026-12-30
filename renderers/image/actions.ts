import { escapeHtml } from "../../html-utils.js";

function field(value: unknown): string {
  if (typeof value === "string") return escapeHtml(value);
  return value == null ? "" : escapeHtml(JSON.stringify(value));
}

function actionRow(value: unknown) {
  if (!value || typeof value !== "object" || !("action" in value)) return "";
  if (typeof value.action !== "string" || !value.action) return "";
  const cells = [
    value.action,
    "when" in value ? value.when : null,
    "softwareAgent" in value ? value.softwareAgent : null,
    "digitalSourceType" in value ? value.digitalSourceType : null,
    "parameters" in value ? value.parameters : null
  ];
  return "<tr>" + cells.map(cell => "<td>" + field(cell) + "</td>").join("") + "</tr>";
}

export function renderActions(data: unknown): string {
  if (!data || typeof data !== "object" || !("actions" in data) ||
      !Array.isArray(data.actions)) return "<p>Invalid C2PA actions assertion.</p>";
  const rows = data.actions.map(actionRow).join("");
  if (!rows) return "<p>No readable C2PA actions.</p>";
  return [
    "<h6>Recorded actions</h6>",
    '<div style="overflow-x:auto" tabindex="0"><table class="byteView"><thead><tr>',
    "<th>Action</th><th>Time</th><th>Software</th><th>Source type</th><th>Parameters</th>",
    "</tr></thead><tbody>", rows, "</tbody></table></div>"
  ].join("");
}
