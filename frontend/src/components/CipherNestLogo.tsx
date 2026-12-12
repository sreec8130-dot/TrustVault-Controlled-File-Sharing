export function CipherNestLogo({ size = 36 }: { size?: number }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 48 48"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      aria-label="TrustVault: Controlled File Sharing Logo"
      className="shrink-0"
    >
      <defs>
        <linearGradient id="cnShieldGrad" x1="6" y1="4" x2="42" y2="44" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#34d399" />
          <stop offset="100%" stopColor="#14b8a6" />
        </linearGradient>
        <linearGradient id="cnDocGrad" x1="16" y1="12" x2="32" y2="34" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#0b1412" />
          <stop offset="100%" stopColor="#152420" />
        </linearGradient>
      </defs>
      {/* Outer Shield */}
      <path
        d="M24 3L7 9.8V22.4C7 33.1 14.2 42.3 24 45C33.8 42.3 41 33.1 41 22.4V9.8L24 3Z"
        fill="#0e1715"
        stroke="url(#cnShieldGrad)"
        strokeWidth="2.4"
        strokeLinejoin="round"
      />
      {/* Document Silhouette */}
      <path
        d="M17 13H26.5L31 17.5V33C31 34.1 30.1 35 29 35H17C15.9 35 15 34.1 15 33V15C15 13.9 15.9 13 17 13Z"
        fill="url(#cnDocGrad)"
        stroke="#2dd4bf"
        strokeWidth="1.5"
        strokeLinejoin="round"
      />
      <path d="M26 13V18H31" stroke="#2dd4bf" strokeWidth="1.5" strokeLinejoin="round" />
      {/* Padlock Emblem */}
      <rect
        x="19"
        y="23"
        width="10"
        height="8"
        rx="2"
        fill="#080d0c"
        stroke="#34d399"
        strokeWidth="1.6"
      />
      <path
        d="M21.2 23V20.8C21.2 19.25 22.45 18 24 18C25.55 18 26.8 19.25 26.8 20.8V23"
        stroke="#34d399"
        strokeWidth="1.6"
        strokeLinecap="round"
      />
      <circle cx="24" cy="27" r="1.2" fill="#34d399" />
    </svg>
  );
}
