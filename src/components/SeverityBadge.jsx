import React from 'react';

function getSeverityClass(level) {
  const upper = String(level || '').toUpperCase();
  if (upper === 'CRITICAL') return 'badge-critical';
  if (upper === 'HIGH') return 'badge-high';
  if (upper === 'MEDIUM' || upper === 'SUSPICIOUS') return 'badge-suspicious';
  if (upper === 'LOW') return 'badge-low';
  if (upper === 'CLEAN') return 'badge-clean';
  return 'badge-neutral';
}

export default function SeverityBadge({ level, label }) {
  return (
    <span className={getSeverityClass(level)}>
      {label || level || 'UNKNOWN'}
    </span>
  );
}
