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
  const accent = variant === 'monochrome' ? 'currentColor' : 'var(--pv-accent)';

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
      {/* Prisma hexagonal isométrico facetado en 3 planos (refracción + bóveda sellada) */}
      {/* Faceta superior */}
      <polygon
        points="32,5 56,19 32,32 8,19"
        fill={accent}
        fillOpacity="0.16"
        stroke={accent}
        strokeWidth="2.2"
        strokeLinejoin="round"
      />
      {/* Faceta izquierda */}
      <polygon
        points="8,19 32,32 32,59 8,45"
        fill={accent}
        fillOpacity="0.34"
        stroke={accent}
        strokeWidth="2.2"
        strokeLinejoin="round"
      />
      {/* Faceta derecha */}
      <polygon
        points="56,19 32,32 32,59 56,45"
        fill={accent}
        fillOpacity="0.86"
        stroke={accent}
        strokeWidth="2.2"
        strokeLinejoin="round"
      />

      {/* Cámara hexagonal interior sellada (Vault DEK) */}
      <polygon
        points="32,20 42.4,26 42.4,38 32,44 21.6,38 21.6,26"
        fill={variant === 'monochrome' ? '#ffffff' : 'var(--pv-surface)'}
        stroke={accent}
        strokeWidth="2.2"
        strokeLinejoin="round"
      />

      {/* Núcleo y ranura geométrica de cierre */}
      <circle cx="32" cy="30" r="2.8" fill={accent} />
      <path
        d="M32 32.5V37.5"
        stroke={accent}
        strokeWidth="2.6"
        strokeLinecap="round"
      />
    </svg>
  );
}
