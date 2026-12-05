// White-label reports. The server decides who may use them; these only shape what is shown.
export const MAX_LOGO_BYTES = 200 * 1024;

export function logoProblem(file) {
  if (!file) return "";
  if (!["image/png", "image/jpeg"].includes(file.type)) return "Choose a PNG or JPEG file (SVG is not accepted).";
  if (file.size > MAX_LOGO_BYTES) return "The logo is larger than 200 KB. Make it smaller and try again.";
  return "";
}

// The branding to put on a report, or null for the standard report.
export function activeBranding(view) {
  return view?.active && view.branding ? view.branding : null;
}

export function reportTitle(brand, domain) {
  return `${brand.company_name} - website security report - ${domain}`;
}

// A branded report carries no SNwebshield wording of its own: reviewed-rule and source names become neutral.
export function neutralText(value) {
  if (typeof value === "string") return value.replace(/SNWebShield reviewed rule/gi, "reviewed rule").replace(/SNWebShield checks/gi, "Automated checks");
  if (Array.isArray(value)) return value.map(neutralText);
  if (value && typeof value === "object") return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, neutralText(v)]));
  return value;
}
