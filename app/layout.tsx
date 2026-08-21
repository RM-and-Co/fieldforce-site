import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "Field Force | Sales performance that moves with your team",
  description: "Field Force connects field-sales performance, source-controlled workflows and reporting in one operational platform. A product of RM Digital.",
  metadataBase: new URL("https://fieldforce.rmandco.co.za"),
  openGraph: { title: "Field Force", description: "Every action counted. Every adviser supported. Every team moving forward.", url: "https://fieldforce.rmandco.co.za", siteName: "Field Force", locale: "en_ZA", type: "website", images: [{ url: "/brand/field-force-login-wallpaper-desktop.webp" }] },
  icons: { icon: "/brand/field-force-icon-primary.png", shortcut: "/brand/field-force-icon-primary.png", apple: "/brand/field-force-icon-primary.png" },
};

export default function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) { return <html lang="en"><body>{children}</body></html>; }
