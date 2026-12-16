import { createRootRoute, HeadContent, Outlet, Scripts } from "@tanstack/react-router";
import { AppShell } from "@/components/chrome";
import appCss from "../styles.css?url";

const THEME_BOOT = `(function(){try{var theme=null;var raw=localStorage.getItem("pentledger.v1");if(raw){var data=JSON.parse(raw);if(data&&(data.theme==="dark"||data.theme==="light"))theme=data.theme;}if(!theme)theme=window.matchMedia("(prefers-color-scheme: dark)").matches?"dark":"light";document.documentElement.setAttribute("data-theme",theme);}catch(e){document.documentElement.setAttribute("data-theme","light");}})();`;

export const Route = createRootRoute({
  head: () => ({
    meta: [
      { charSet: "utf-8" },
      { name: "viewport", content: "width=device-width, initial-scale=1" },
      { name: "color-scheme", content: "light dark" },
      { title: "Pentledger" },
      {
        name: "description",
        content:
          "Interactive penetration test report and CVSS workbench for a fictional lab engagement. Every finding, scored, tracked, and fixed.",
      },
      { name: "theme-color", content: "#0f5e59" },
      { name: "twitter:card", content: "summary_large_image" },
      { property: "og:title", content: "Pentledger" },
      { property: "og:type", content: "website" },
      { property: "og:image", content: "https://pentledger.zighresume.com/og.jpg" },
      { property: "og:image:width", content: "1200" },
      { property: "og:image:height", content: "630" },
      { name: "twitter:image", content: "https://pentledger.zighresume.com/og.jpg" },
      { property: "og:image:alt", content: "Pentledger penetration test report screen for a fictional lab engagement" },
      { name: "apple-mobile-web-app-title", content: "Pentledger" },
      { name: "apple-mobile-web-app-status-bar-style", content: "black" },
    ],
    links: [
      { rel: "icon", href: "/favicon.ico", sizes: "32x32" },
      { rel: "icon", type: "image/svg+xml", href: "/favicon.svg" },
      { rel: "stylesheet", href: appCss },
      { rel: "manifest", href: "/manifest.webmanifest" },
      { rel: "apple-touch-icon", href: "/apple-touch-icon.png" },
    ],
  }),
  component: RootComponent,
});

function RootComponent() {
  return (
    <html lang="en" suppressHydrationWarning>
      <head>
        <script dangerouslySetInnerHTML={{ __html: THEME_BOOT }} />
        <HeadContent />
      </head>
      <body>
        <AppShell>
          <Outlet />
        </AppShell>
        <Scripts />
      </body>
    </html>
  );
}
