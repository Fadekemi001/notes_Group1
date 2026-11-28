import './globals.css';

export const metadata = {
  title: 'Vault Notes',
  description: 'A private, encrypted home for your notes.',
};

export default function RootLayout({ children }) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}
