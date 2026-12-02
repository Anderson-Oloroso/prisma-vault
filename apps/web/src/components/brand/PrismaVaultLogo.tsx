import { cn } from '../../lib/utils';

export function PrismaVaultLogo({
  size = 36,
  variant = 'color',
  className
}: {
  size?: number;
  variant?: 'color' | 'monochrome';
  className?: string;
}) {
  const topFacet = variant === 'monochrome' ? 'currentColor' : 'var(--pv-accent-gold)';
  const leftFacet = variant === 'monochrome' ? 'currentColor' : 'var(--pv-accent-warm)';
  const rightFacet = variant === 'monochrome' ? 'currentColor' : 'var(--pv-accent)';
  const coreFill = variant === 'monochrome' ? '#ffffff' : 'var(--pv-surface)';
  const coreStroke = variant === 'monochrome' ? 'currentColor' : 'var(--pv-accent-warm)';
  const keyholeCircle = variant === 'monochrome' ? 'currentColor' : 'var(--pv-accent-warm)';
  const keyholeStem = variant === 'monochrome' ? 'currentColor' : 'var(--pv-accent)';

  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 64 64"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      role="img"
      aria-label="Prisma Vault"
      className={cn('shrink-0', className)}
    >
      {/* Prisma hexagonal isométrico facetado en 3 planos (refracción carmesí → naranja → dorado) */}
      {/* Faceta superior */}
      <polygon
        points="32,5 56,19 32,32 8,19"
        fill={topFacet}
        fillOpacity={variant === 'monochrome' ? '0.16' : '0.28'}
        stroke={topFacet}
        strokeWidth="2.2"
        strokeLinejoin="round"
      />
      {/* Faceta izquierda */}
      <polygon
        points="8,19 32,32 32,59 8,45"
        fill={leftFacet}
        fillOpacity={variant === 'monochrome' ? '0.34' : '0.42'}
        stroke={leftFacet}
        strokeWidth="2.2"
        strokeLinejoin="round"
      />
      {/* Faceta derecha */}
      <polygon
        points="56,19 32,32 32,59 56,45"
        fill={rightFacet}
        fillOpacity={variant === 'monochrome' ? '0.86' : '0.90'}
        stroke={rightFacet}
        strokeWidth="2.2"
        strokeLinejoin="round"
      />

      {/* Cámara hexagonal interior sellada (Vault DEK) */}
      <polygon
        points="32,20 42.4,26 42.4,38 32,44 21.6,38 21.6,26"
        fill={coreFill}
        stroke={coreStroke}
        strokeWidth="2.2"
        strokeLinejoin="round"
      />

      {/* Núcleo y ranura geométrica de cierre */}
      <circle cx="32" cy="30" r="2.8" fill={keyholeCircle} />
      <path
        d="M32 32.5V37.5"
        stroke={keyholeStem}
        strokeWidth="2.6"
        strokeLinecap="round"
      />
    </svg>
  );
}
