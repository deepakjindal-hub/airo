import { useEffect, useRef } from 'react';
import { X } from 'lucide-react';

declare global {
  interface Window {
    adsbygoogle?: Array<Record<string, unknown>>;
  }
}

interface GoogleAdBannerProps {
  onUpgradeClick: () => void;
  onDismiss?: () => void;
  placement?: 'dashboard' | 'footer';
}

const ADSENSE_CLIENT_ID = (import.meta.env.VITE_ADSENSE_CLIENT_ID as string | undefined)?.trim() || '';
const ADSENSE_SLOT_DESKTOP = (import.meta.env.VITE_ADSENSE_SLOT_DESKTOP as string | undefined)?.trim() || '';
const ADSENSE_SLOT_MOBILE = (import.meta.env.VITE_ADSENSE_SLOT_MOBILE as string | undefined)?.trim() || '';

const VALID_PUB_ID = /^ca-pub-\d{10,20}$/.test(ADSENSE_CLIENT_ID);
const VALID_DESKTOP_SLOT = /^\d{6,20}$/.test(ADSENSE_SLOT_DESKTOP);
const VALID_MOBILE_SLOT = /^\d{6,20}$/.test(ADSENSE_SLOT_MOBILE);

function loadAdSenseScript(clientId: string) {
  if (typeof document === 'undefined') return;
  const existing = document.querySelector('script[data-sentinel-adsense="true"]');
  if (existing) return;

  const script = document.createElement('script');
  script.async = true;
  script.crossOrigin = 'anonymous';
  script.dataset.sentinelAdsense = 'true';
  script.src = `https://pagead2.googlesyndication.com/pagead/js/adsbygoogle.js?client=${encodeURIComponent(
    clientId
  )}`;
  document.head.appendChild(script);
}

/**
 * Responsive Google AdSense placement for Desktop and Mobile viewports.
 * - Live mode: renders real <ins class="adsbygoogle"> slots when valid
 *   VITE_ADSENSE_CLIENT_ID and slot IDs are configured.
 * - Preview mode: renders a crisp, non-intrusive ad slot frame labeled
 *   "Advertisement" with an upgrade link to the ad-free 1-Year Pro plan.
 */
export function GoogleAdBanner({
  onUpgradeClick,
  onDismiss,
  placement = 'footer',
}: GoogleAdBannerProps) {
  const desktopPushedRef = useRef(false);
  const mobilePushedRef = useRef(false);

  const hasLiveDesktop = VALID_PUB_ID && VALID_DESKTOP_SLOT;
  const hasLiveMobile = VALID_PUB_ID && VALID_MOBILE_SLOT;

  useEffect(() => {
    if (!VALID_PUB_ID) return;
    loadAdSenseScript(ADSENSE_CLIENT_ID);

    const isDesktopViewport =
      typeof window !== 'undefined' ? window.innerWidth >= 768 : true;

    try {
      if (isDesktopViewport && hasLiveDesktop && !desktopPushedRef.current) {
        desktopPushedRef.current = true;
        (window.adsbygoogle = window.adsbygoogle || []).push({});
      } else if (!isDesktopViewport && hasLiveMobile && !mobilePushedRef.current) {
        mobilePushedRef.current = true;
        (window.adsbygoogle = window.adsbygoogle || []).push({});
      }
    } catch {
      // Ignore ad-blocker or duplicate push exceptions gracefully
    }
  }, [hasLiveDesktop, hasLiveMobile]);

  const spacingClass = placement === 'footer' ? 'mt-8' : 'my-6';

  return (
    <aside
      aria-label="Advertisement"
      className={`${spacingClass} w-full rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111821] overflow-hidden`}
    >
      {/* Subtle compliance label bar */}
      <div className="px-4 py-1.5 border-b border-slate-100 dark:border-slate-800/80 flex items-center justify-between gap-3 text-[11px] text-slate-500 dark:text-slate-400">
        <div className="flex items-center gap-2">
          <span>Advertisement</span>
          <span aria-hidden="true">·</span>
          <span>Free Plan</span>
        </div>

        <div className="flex items-center gap-3 shrink-0">
          <button
            type="button"
            onClick={onUpgradeClick}
            className="text-blue-700 dark:text-blue-400 hover:underline whitespace-nowrap"
          >
            Remove ads with Pro
          </button>
          {onDismiss && (
            <button
              type="button"
              onClick={onDismiss}
              aria-label="Hide advertisement"
              className="p-0.5 text-slate-400 hover:text-slate-700 dark:hover:text-slate-200"
            >
              <X className="w-3.5 h-3.5" />
            </button>
          )}
        </div>
      </div>

      {/* Desktop responsive slot (728x90 footprint) */}
      <div className="hidden md:flex items-center justify-center min-h-[90px] px-6 py-3 bg-slate-50/60 dark:bg-[#0B0F14]/60">
        {hasLiveDesktop ? (
          <ins
            className="adsbygoogle"
            style={{ display: 'inline-block', width: '728px', height: '90px' }}
            data-ad-client={ADSENSE_CLIENT_ID}
            data-ad-slot={ADSENSE_SLOT_DESKTOP}
          />
        ) : (
          <div className="w-full max-w-[728px] min-h-[72px] rounded-lg border border-dashed border-slate-300 dark:border-slate-700 flex items-center justify-between gap-6 px-5 py-3">
            <div className="min-w-0">
              <p className="text-xs font-medium text-slate-800 dark:text-slate-200">
                Desktop Ad Unit (728 × 90 Responsive Leaderboard)
              </p>
              <p className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5">
                Configure <span className="font-mono">VITE_ADSENSE_CLIENT_ID</span> and{' '}
                <span className="font-mono">VITE_ADSENSE_SLOT_DESKTOP</span> to serve live Google Ads.
              </p>
            </div>
            <button
              type="button"
              onClick={onUpgradeClick}
              className="px-3.5 py-2 text-xs font-medium rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-[#111821] text-slate-800 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0"
            >
              Go Ad-Free
            </button>
          </div>
        )}
      </div>

      {/* Mobile responsive slot (320x100 footprint) */}
      <div className="flex md:hidden items-center justify-center min-h-[84px] px-4 py-3 bg-slate-50/60 dark:bg-[#0B0F14]/60">
        {hasLiveMobile ? (
          <ins
            className="adsbygoogle"
            style={{ display: 'inline-block', width: '320px', height: '100px' }}
            data-ad-client={ADSENSE_CLIENT_ID}
            data-ad-slot={ADSENSE_SLOT_MOBILE}
          />
        ) : (
          <div className="w-full max-w-[360px] rounded-lg border border-dashed border-slate-300 dark:border-slate-700 px-3.5 py-3 text-center space-y-1.5">
            <p className="text-xs font-medium text-slate-800 dark:text-slate-200">
              Mobile Ad Unit (320 × 100 Banner)
            </p>
            <p className="text-[11px] text-slate-500 dark:text-slate-400">
              Set <span className="font-mono">VITE_ADSENSE_SLOT_MOBILE</span> for live mobile ads.
            </p>
          </div>
        )}
      </div>
    </aside>
  );
}
