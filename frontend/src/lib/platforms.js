// How to prove ownership on hosted platforms. You cannot upload a file to /.well-known there, so it is DNS or the meta tag.
export const PLATFORM_GUIDE = [
  { name: "Shopify", text: "use the DNS TXT record where your domain is managed, or paste the meta tag inside <head> in Online Store, Themes, Edit code, theme.liquid." },
  { name: "Wix", text: "use the DNS TXT record (Wix Domains, if you bought it there), or add the meta tag in Settings, Custom code, placed in the head." },
  { name: "Squarespace", text: "use the DNS TXT record in your domain's DNS settings, or add the meta tag in Settings, Advanced, Code Injection, Header (needs a plan that has it)." },
  { name: "WordPress.com", text: "use the DNS TXT record in your domain's DNS settings. Adding the meta tag needs a plan that lets you edit the head." },
];
export const PLATFORM_ADDRESS_NOTE = "This works for your own domain. Free platform addresses (name.myshopify.com, name.wixsite.com and similar) cannot be verified with DNS or a file because the platform owns that domain: connect your own domain and add that instead.";
