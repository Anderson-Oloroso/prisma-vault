import type * as React from 'react';
import { cn } from '../../lib/utils';

type AlertVariant = 'info' | 'warning' | 'destructive' | 'success';

const alertClasses: Record<AlertVariant, string> = {
  info: 'border-accent/40 bg-accent/10 text-foreground',
  warning: 'border-warning/40 bg-warning/10 text-foreground',
  destructive: 'border-destructive/50 bg-destructive/10 text-foreground',
  success: 'border-success/40 bg-success/10 text-foreground'
};

export function Alert({
  className,
  variant = 'info',
  role = 'status',
  ...props
}: React.HTMLAttributes<HTMLDivElement> & { variant?: AlertVariant }) {
  return (
    <div
      role={role}
      className={cn('rounded-lg border p-3.5 text-sm leading-relaxed', alertClasses[variant], className)}
      {...props}
    />
  );
}
