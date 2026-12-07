// The product name and domain come from ONE file shared with the backend: backend/app/brand.json. The build may override it with
// BRAND_NAME, BRAND_SHORT and SITE_DOMAIN (vite.config.js defines __BRAND__); tests and tools read the file itself.
import file from "../../../backend/app/brand.json" with { type: "json" };

export const BRAND = typeof __BRAND__ !== "undefined" ? __BRAND__ : file;   // eslint-disable-line no-undef
export const BRAND_NAME = BRAND.name;
export const BRAND_SHORT = BRAND.short;
