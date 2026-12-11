import type { Metadata } from 'next';
import { IBM_Plex_Sans, JetBrains_Mono } from 'next/font/google';
import './globals.css';

const ibmPlexSans = IBM_Plex_Sans({
  subsets: ['latin', 'vietnamese'],
  weight: ['400', '500', '600', '700'],
  variable: '--font-ibm-plex-sans',
});

const jetbrainsMono = JetBrains_Mono({
  subsets: ['latin', 'vietnamese'],
  weight: ['400', '500', '600'],
  variable: '--font-jetbrains-mono',
});

export const metadata: Metadata = {
  title: 'Tin nhắn bảo mật',
  description: 'Ứng dụng nhắn tin bảo mật đầu cuối',
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="vi" className={`${ibmPlexSans.variable} ${jetbrainsMono.variable}`}>
      <body className="m-0 p-0 h-screen overflow-hidden antialiased bg-[#0B141A] text-[#E9EDEF]">
        {children}
      </body>
    </html>
  );
}
