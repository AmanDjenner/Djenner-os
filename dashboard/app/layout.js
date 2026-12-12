import './globals.css';

export const metadata = {
  title: 'DJENNER OS — Centru de control',
  description: 'Starea proiectului DJENNER OS',
};

export default function RootLayout({ children }) {
  return (
    <html lang="ro">
      <body>{children}</body>
    </html>
  );
}
