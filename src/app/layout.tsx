import type { Metadata } from "next";
import type { ReactNode } from "react";
import "./globals.css";

export const metadata: Metadata = {
  title: "OAuth 2.1 + PKCE MCP & A2A Auth Starter",
  description:
    "Unified OAuth 2.1 + PKCE authorization starter for MCP and A2A servers under Agentic AI Foundation standards.",
};

export default function RootLayout({ children }: { children: ReactNode }) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}
