interface AiroLogoProps {
  size?: 'sm' | 'md';
  showWordmark?: boolean;
}

/**
 * Custom geometric security emblem for Airo:
 * Faceted shield enclosing an upward protective "A" chevron and central keystone diamond.
 */
export function AiroLogo({ size = 'md', showWordmark = true }: AiroLogoProps) {
  const iconBox = size === 'sm' ? 'w-7 h-7' : 'w-8 h-8';
  const wordmarkClass =
    size === 'sm'
      ? 'font-brand text-[20px] leading-none font-semibold tracking-[-0.02em]'
      : 'font-brand text-[23px] leading-none font-semibold tracking-[-0.025em]';

  return (
    <span className="inline-flex items-center gap-2.5 shrink-0 select-none">
      <svg
        viewBox="0 0 40 40"
        fill="none"
        xmlns="http://www.w3.org/2000/svg"
        className={`${iconBox} shrink-0`}
        aria-hidden="true"
      >
        <defs>
          <linearGradient id="airo-shield-bg" x1="4" y1="2" x2="36" y2="38" gradientUnits="userSpaceOnUse">
            <stop offset="0%" stopColor="#1E3A8A" />
            <stop offset="55%" stopColor="#172554" />
            <stop offset="100%" stopColor="#0F172A" />
          </linearGradient>
          <linearGradient id="airo-edge" x1="6" y1="4" x2="34" y2="36" gradientUnits="userSpaceOnUse">
            <stop offset="0%" stopColor="#93C5FD" />
            <stop offset="100%" stopColor="#2563EB" />
          </linearGradient>
          <linearGradient id="airo-peak" x1="12" y1="10" x2="28" y2="30" gradientUnits="userSpaceOnUse">
            <stop offset="0%" stopColor="#FFFFFF" />
            <stop offset="100%" stopColor="#BFDBFE" />
          </linearGradient>
        </defs>

        {/* Outer sculpted shield */}
        <path
          d="M20 2.5L34.5 8.2V18.8C34.5 27.6 28.4 34.8 20 37.5C11.6 34.8 5.5 27.6 5.5 18.8V8.2L20 2.5Z"
          fill="url(#airo-shield-bg)"
          stroke="url(#airo-edge)"
          strokeWidth="1.5"
          strokeLinejoin="round"
        />

        {/* Stylized "A" security chevron */}
        <path
          d="M20 10.5L28.5 27H24.6L20 17.6L15.4 27H11.5L20 10.5Z"
          fill="url(#airo-peak)"
        />

        {/* Central lock keystone diamond */}
        <path
          d="M20 21.8L22.6 24.4L20 27L17.4 24.4L20 21.8Z"
          fill="#60A5FA"
        />
      </svg>

      {showWordmark && (
        <span
          className={`${wordmarkClass} text-slate-900 dark:text-slate-100 whitespace-nowrap`}
        >
          Airo
        </span>
      )}
    </span>
  );
}
