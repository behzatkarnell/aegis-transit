import React, { useEffect, useRef, useState } from 'react';
import type {
  AegisSystemState,
  Language,
  RelayNodeState,
  RelayStatus,
  ThemeMode,
} from '../types/aegis';
import { formatBytes } from '../utils/cryptoFormat';

export type QuickScenarioKind = 'transit' | 'crash4';

export interface SimTelemetryEvent {
  id: string;
  ts: string;
  level: 'info' | 'ok' | 'warn' | 'slash' | 'purge';
  message: string;
}

export interface NetworkCanvasProps {
  lang: Language;
  theme: ThemeMode;
  systemState: AegisSystemState;
  onToggleRelay: (relay: RelayNodeState) => Promise<void>;
}

interface Palette {
  bg: string;
  gridDot: string;
  curve: string;
  curveActive: string;
  curveHover: string;
  curveWarn: string;
  curveErr: string;
  nodeFill: string;
  text: string;
  muted: string;
  ok: string;
  warn: string;
  err: string;
  pillBorder: string;
  haloOk: string;
  haloErr: string;
  particleGlowOk: string;
  particleGlowErr: string;
}

const DARK_PALETTE: Palette = {
  bg: '#1A1A17',
  gridDot: 'rgba(243,241,236,0.05)',
  curve: 'rgba(243,241,236,0.12)',
  curveActive: 'rgba(52,211,153,0.34)',
  curveHover: 'rgba(52,211,153,0.52)',
  curveWarn: 'rgba(245,158,11,0.28)',
  curveErr: 'rgba(248,113,113,0.24)',
  nodeFill: '#242420',
  text: '#F3F1EC',
  muted: '#9B978E',
  ok: '#34D399',
  warn: '#F59E0B',
  err: '#F87171',
  pillBorder: 'rgba(243,241,236,0.14)',
  haloOk: 'rgba(52,211,153,0.14)',
  haloErr: 'rgba(248,113,113,0.16)',
  particleGlowOk: 'rgba(52,211,153,0.28)',
  particleGlowErr: 'rgba(248,113,113,0.28)',
};

const LIGHT_PALETTE: Palette = {
  bg: '#FAF9F6',
  gridDot: 'rgba(26,25,23,0.06)',
  curve: 'rgba(26,25,23,0.12)',
  curveActive: 'rgba(15,138,95,0.30)',
  curveHover: 'rgba(15,138,95,0.48)',
  curveWarn: 'rgba(194,120,3,0.28)',
  curveErr: 'rgba(200,55,75,0.24)',
  nodeFill: '#FFFFFF',
  text: '#1A1917',
  muted: '#6E6B64',
  ok: '#0F8A5F',
  warn: '#C27803',
  err: '#C8374B',
  pillBorder: 'rgba(26,25,23,0.14)',
  haloOk: 'rgba(15,138,95,0.10)',
  haloErr: 'rgba(200,55,75,0.12)',
  particleGlowOk: 'rgba(15,138,95,0.22)',
  particleGlowErr: 'rgba(200,55,75,0.22)',
};

interface PacketParticle {
  id: number;
  segment: 's2r' | 'r2b';
  relayIdx: number;
  t: number;
  speed: number;
  kind: 'ok' | 'err';
  trail: Array<{ x: number; y: number }>;
}

interface RingPulse {
  x: number;
  y: number;
  radius: number;
  maxRadius: number;
  alpha: number;
  kind: 'ok' | 'warn' | 'err';
}

interface RelayLayoutPos {
  x: number;
  y: number;
  r: number;
  relay: RelayNodeState;
}

const CANVAS_HEIGHT = 340;
const RELAY_X_FRACS = [0.26, 0.38, 0.5, 0.62, 0.74];
const RELAY_Y_FRACS = [0.32, 0.68];

function quadBezier(
  p0x: number,
  p0y: number,
  cx: number,
  cy: number,
  p1x: number,
  p1y: number,
  t: number
): { x: number; y: number } {
  const mt = 1 - t;
  return {
    x: mt * mt * p0x + 2 * mt * t * cx + t * t * p1x,
    y: mt * mt * p0y + 2 * mt * t * cy + t * t * p1y,
  };
}

function drawRoundedRect(
  ctx: CanvasRenderingContext2D,
  x: number,
  y: number,
  w: number,
  h: number,
  radius: number
): void {
  const r = Math.min(radius, w / 2, h / 2);
  ctx.beginPath();
  ctx.moveTo(x + r, y);
  ctx.lineTo(x + w - r, y);
  ctx.quadraticCurveTo(x + w, y, x + w, y + r);
  ctx.lineTo(x + w, y + h - r);
  ctx.quadraticCurveTo(x + w, y + h, x + w - r, y + h);
  ctx.lineTo(x + r, y + h);
  ctx.quadraticCurveTo(x, y + h, x, y + h - r);
  ctx.lineTo(x, y + r);
  ctx.quadraticCurveTo(x, y, x + r, y);
  ctx.closePath();
}

function buildFallbackRelays(): RelayNodeState[] {
  return Array.from({ length: 10 }, (_, idx) => ({
    index: idx,
    relay_id: `relay-${idx + 1}`,
    label: `R${idx + 1}`,
    status: 'ONLINE_STORING',
    shard_index: idx,
    stored_bytes: 0,
    purge_committed: false,
  }));
}

function getRelayStatusLabel(status: RelayStatus, lang: Language): string {
  if (status === 'ONLINE_STORING') {
    return lang === 'tr' ? 'Çevrimiçi' : 'Online';
  }
  if (status === 'OFFLINE_CRASHED') {
    return lang === 'tr' ? 'Çevrimdışı' : 'Offline';
  }
  return lang === 'tr' ? 'İmha Edildi' : 'Wiped';
}

export const NetworkCanvas: React.FC<NetworkCanvasProps> = ({
  lang,
  theme,
  systemState,
  onToggleRelay,
}) => {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const canvasRef = useRef<HTMLCanvasElement | null>(null);

  const stateRef = useRef<AegisSystemState>(systemState);
  stateRef.current = systemState;

  const langRef = useRef<Language>(lang);
  langRef.current = lang;

  const themeRef = useRef<ThemeMode>(theme);
  themeRef.current = theme;

  const hoveredRelayIdxRef = useRef<number | null>(null);
  const relayPositionsRef = useRef<RelayLayoutPos[]>([]);
  const particlesRef = useRef<PacketParticle[]>([]);
  const pulsesRef = useRef<RingPulse[]>([]);
  const nextParticleIdRef = useRef<number>(1);
  const lastSessionSigRef = useRef<string>('');
  const lastFraudSigRef = useRef<string>('');
  const lastPurgeSigRef = useRef<boolean>(false);

  const [canvasWidth, setCanvasWidth] = useState<number>(800);
  const [hoveredRelay, setHoveredRelay] = useState<{
    relay: RelayNodeState;
    x: number;
    y: number;
  } | null>(null);

  // Trigger packet bursts and shockwaves on session updates, purge, or fraud slash
  useEffect(() => {
    const sess = systemState.session;
    const fraud = systemState.last_fraud_proof;
    const purged =
      Boolean(sess?.purge_executed) ||
      systemState.relays.some((r) => r.status === 'ZEROIZED_PURGED');

    const sessSig = sess
      ? `${sess.session_id}:${sess.total_chunks}:${sess.active}:${sess.completed}`
      : '';
    if (sessSig && sessSig !== lastSessionSigRef.current) {
      lastSessionSigRef.current = sessSig;
      const relays = systemState.relays.length > 0 ? systemState.relays : buildFallbackRelays();
      const alive = relays.filter((r) => r.status !== 'OFFLINE_CRASHED');
      const pool = alive.length > 0 ? alive : relays;
      const kind: 'ok' | 'err' = sess?.error ? 'err' : 'ok';

      for (let i = 0; i < 18; i += 1) {
        const target = pool[i % pool.length];
        particlesRef.current.push({
          id: nextParticleIdRef.current++,
          segment: i % 2 === 0 ? 's2r' : 'r2b',
          relayIdx: target.index,
          t: (i % 5) * 0.08,
          speed: 0.011 + Math.random() * 0.005,
          kind,
          trail: [],
        });
      }
    }

    const fraudSig = fraud
      ? `${fraud.session_id}:${fraud.corrupted_chunk_idx}:${fraud.block_height ?? 0}`
      : '';
    if (fraudSig && fraudSig !== lastFraudSigRef.current) {
      lastFraudSigRef.current = fraudSig;
      const canvas = canvasRef.current;
      if (canvas) {
        pulsesRef.current.push({
          x: canvas.clientWidth * 0.9,
          y: CANVAS_HEIGHT * 0.5,
          radius: 22,
          maxRadius: 84,
          alpha: 0.85,
          kind: 'err',
        });
      }
    }

    if (purged && !lastPurgeSigRef.current) {
      lastPurgeSigRef.current = true;
      for (const pos of relayPositionsRef.current) {
        pulsesRef.current.push({
          x: pos.x,
          y: pos.y,
          radius: pos.r,
          maxRadius: 46,
          alpha: 0.8,
          kind: 'warn',
        });
      }
    } else if (!purged) {
      lastPurgeSigRef.current = false;
    }
  }, [systemState.session, systemState.last_fraud_proof, systemState.relays]);

  // 60fps Retina-scaled Canvas Draw Loop
  useEffect(() => {
    const container = containerRef.current;
    const canvas = canvasRef.current;
    if (!container || !canvas) return;

    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    let width = Math.max(320, container.clientWidth);
    const height = CANVAS_HEIGHT;

    const resize = () => {
      if (!container || !canvas) return;
      width = Math.max(320, container.clientWidth);
      setCanvasWidth(width);
      const dpr = Math.min(window.devicePixelRatio || 1, 2);
      canvas.width = Math.floor(width * dpr);
      canvas.height = Math.floor(height * dpr);
      canvas.style.width = `${width}px`;
      canvas.style.height = `${height}px`;
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    };

    resize();
    const observer = new ResizeObserver(resize);
    observer.observe(container);

    let rafId = 0;
    let frame = 0;

    const draw = () => {
      frame += 1;
      const st = stateRef.current;
      const currentLang = langRef.current;
      const pal = themeRef.current === 'light' ? LIGHT_PALETTE : DARK_PALETTE;

      // 1. Background fill
      ctx.fillStyle = pal.bg;
      ctx.fillRect(0, 0, width, height);

      // 2. Subtle dot grid
      ctx.fillStyle = pal.gridDot;
      const gridStep = 22;
      for (let gx = 12; gx < width; gx += gridStep) {
        for (let gy = 14; gy < height; gy += gridStep) {
          ctx.fillRect(gx, gy, 1.25, 1.25);
        }
      }

      // 3. Layout anchors & relay positions
      const centerY = height * 0.5;
      const senderX = width * 0.1;
      const receiverX = width * 0.9;
      const pillW = Math.min(94, Math.max(58, senderX * 1.65));
      const pillH = 36;
      const relayR = width < 480 ? 14 : 18;

      const relayList =
        st.relays.length > 0 ? st.relays : buildFallbackRelays();

      const positions: RelayLayoutPos[] = [];
      if (relayList.length === 10) {
        relayList.forEach((relay, idx) => {
          const row = idx < 5 ? 0 : 1;
          const col = idx % 5;
          positions.push({
            x: width * RELAY_X_FRACS[col],
            y: height * RELAY_Y_FRACS[row],
            r: relayR,
            relay,
          });
        });
      } else {
        const colsPerRow = Math.max(1, Math.ceil(relayList.length / 2));
        relayList.forEach((relay, idx) => {
          const row = idx < colsPerRow ? 0 : 1;
          const col = idx < colsPerRow ? idx : idx - colsPerRow;
          const frac =
            colsPerRow === 1
              ? 0.5
              : RELAY_X_FRACS[0] +
                (col / (colsPerRow - 1)) * (RELAY_X_FRACS[4] - RELAY_X_FRACS[0]);
          positions.push({
            x: width * frac,
            y: height * RELAY_Y_FRACS[row],
            r: relayR,
            relay,
          });
        });
      }
      relayPositionsRef.current = positions;

      const sStartX = senderX + pillW / 2 + 5;
      const rxEndX = receiverX - pillW / 2 - 5;
      const isTransferActive = Boolean(st.session?.active);
      const isTransferCompleted = Boolean(st.session?.completed && !st.session?.error);
      const isSlashed = st.settlement?.status === 'DisputedSlashed';

      // 4. Calm ambient flow particles when relays are online
      const spawnInterval = isTransferActive ? 10 : 24;
      if (frame % spawnInterval === 0) {
        const online = positions.filter((p) => p.relay.status === 'ONLINE_STORING');
        if (online.length > 0) {
          const slot = Math.floor(frame / spawnInterval);
          const target = online[slot % online.length];
          particlesRef.current.push({
            id: nextParticleIdRef.current++,
            segment: slot % 2 === 0 ? 's2r' : 'r2b',
            relayIdx: target.relay.index,
            t: 0,
            speed: isTransferActive ? 0.012 : 0.007,
            kind: isSlashed ? 'err' : 'ok',
            trail: [],
          });
        }
      }

      // 5. Quadratic bezier curves: Sender -> Relays -> Receiver
      for (const pos of positions) {
        const isOffline = pos.relay.status === 'OFFLINE_CRASHED';
        const isPurged = pos.relay.status === 'ZEROIZED_PURGED';
        const isHovered = hoveredRelayIdxRef.current === pos.relay.index;

        ctx.save();
        if (isOffline) {
          ctx.setLineDash([4, 4]);
          ctx.strokeStyle = pal.curveErr;
          ctx.lineWidth = isHovered ? 1.4 : 1;
        } else if (isPurged) {
          ctx.setLineDash([2, 4]);
          ctx.strokeStyle = pal.curveWarn;
          ctx.lineWidth = isHovered ? 1.4 : 1;
        } else {
          ctx.strokeStyle = isHovered
            ? pal.curveHover
            : isTransferActive
              ? pal.curveActive
              : pal.curve;
          ctx.lineWidth = isHovered ? 1.6 : 1.1;
        }

        const rLeftX = pos.x - pos.r - 4;
        const sCtrlX = sStartX + (rLeftX - sStartX) * 0.45;
        ctx.beginPath();
        ctx.moveTo(sStartX, centerY);
        ctx.quadraticCurveTo(sCtrlX, centerY, rLeftX, pos.y);
        ctx.stroke();

        const rRightX = pos.x + pos.r + 4;
        const rCtrlX = rxEndX - (rxEndX - rRightX) * 0.45;
        ctx.beginPath();
        ctx.moveTo(rRightX, pos.y);
        ctx.quadraticCurveTo(rCtrlX, centerY, rxEndX, centerY);
        ctx.stroke();
        ctx.restore();
      }

      // 6. Flowing particles with subtle trail
      const nextParticles: PacketParticle[] = [];
      for (const p of particlesRef.current) {
        p.t += p.speed;
        if (p.t >= 1) continue;

        const target = positions.find((pos) => pos.relay.index === p.relayIdx);
        if (!target || target.relay.status === 'OFFLINE_CRASHED') continue;

        const rLeftX = target.x - target.r - 4;
        const rRightX = target.x + target.r + 4;

        const pt =
          p.segment === 's2r'
            ? quadBezier(
                sStartX,
                centerY,
                sStartX + (rLeftX - sStartX) * 0.45,
                centerY,
                rLeftX,
                target.y,
                p.t
              )
            : quadBezier(
                rRightX,
                target.y,
                rxEndX - (rxEndX - rRightX) * 0.45,
                centerY,
                rxEndX,
                centerY,
                p.t
              );

        p.trail.push({ x: pt.x, y: pt.y });
        if (p.trail.length > 7) p.trail.shift();

        const particleColor = p.kind === 'err' ? pal.err : pal.ok;
        const glowColor = p.kind === 'err' ? pal.particleGlowErr : pal.particleGlowOk;

        for (let k = 0; k < p.trail.length - 1; k += 1) {
          const ratio = (k + 1) / p.trail.length;
          ctx.save();
          ctx.globalAlpha = ratio * 0.45;
          ctx.strokeStyle = particleColor;
          ctx.lineWidth = 1.6;
          ctx.beginPath();
          ctx.moveTo(p.trail[k].x, p.trail[k].y);
          ctx.lineTo(p.trail[k + 1].x, p.trail[k + 1].y);
          ctx.stroke();
          ctx.restore();
        }

        ctx.fillStyle = glowColor;
        ctx.beginPath();
        ctx.arc(pt.x, pt.y, 4.8, 0, Math.PI * 2);
        ctx.fill();

        ctx.fillStyle = particleColor;
        ctx.beginPath();
        ctx.arc(pt.x, pt.y, 2.2, 0, Math.PI * 2);
        ctx.fill();

        nextParticles.push(p);
      }
      particlesRef.current = nextParticles;

      // 7. Expanding shockwaves (purge / slash / toggle)
      const nextPulses: RingPulse[] = [];
      for (const pulse of pulsesRef.current) {
        pulse.radius += (pulse.maxRadius - pulse.radius) * 0.09 + 0.7;
        pulse.alpha *= 0.93;
        if (pulse.alpha > 0.04 && pulse.radius < pulse.maxRadius) {
          ctx.save();
          ctx.strokeStyle =
            pulse.kind === 'err' ? pal.err : pulse.kind === 'warn' ? pal.warn : pal.ok;
          ctx.globalAlpha = pulse.alpha;
          ctx.lineWidth = 1.6;
          ctx.beginPath();
          ctx.arc(pulse.x, pulse.y, pulse.radius, 0, Math.PI * 2);
          ctx.stroke();
          ctx.restore();
          nextPulses.push(pulse);
        }
      }
      pulsesRef.current = nextPulses;

      // 8. Sender Pill Card (x = 10%, y = 50%)
      const senderLabel = currentLang === 'tr' ? 'Gönderici' : 'Sender';
      const sLeft = senderX - pillW / 2;
      const sTop = centerY - pillH / 2;

      if (isTransferActive) {
        const pulseAlpha = 0.14 + Math.sin(frame * 0.08) * 0.07;
        ctx.save();
        ctx.globalAlpha = pulseAlpha;
        ctx.fillStyle = pal.ok;
        drawRoundedRect(ctx, sLeft - 4, sTop - 4, pillW + 8, pillH + 8, 22);
        ctx.fill();
        ctx.restore();
      }

      ctx.fillStyle = pal.nodeFill;
      ctx.strokeStyle = isTransferActive ? pal.ok : pal.pillBorder;
      ctx.lineWidth = isTransferActive ? 1.5 : 1.1;
      drawRoundedRect(ctx, sLeft, sTop, pillW, pillH, 18);
      ctx.fill();
      ctx.stroke();

      ctx.fillStyle = pal.text;
      ctx.font = '600 12px "Plus Jakarta Sans", system-ui, sans-serif';
      ctx.textAlign = 'center';
      ctx.textBaseline = 'middle';
      ctx.fillText(senderLabel, senderX, centerY + 0.5);

      // 9. Relay Swarm Nodes (2x5 grid, centered R1..R10 inside r=18px circles)
      for (const pos of positions) {
        const { x, y, r, relay } = pos;
        const isOffline = relay.status === 'OFFLINE_CRASHED';
        const isPurged = relay.status === 'ZEROIZED_PURGED';
        const isHovered = hoveredRelayIdxRef.current === relay.index;

        if (isHovered) {
          ctx.save();
          ctx.strokeStyle = isOffline ? pal.err : isPurged ? pal.warn : pal.ok;
          ctx.globalAlpha = 0.32;
          ctx.lineWidth = 2;
          ctx.beginPath();
          ctx.arc(x, y, r + 4.5, 0, Math.PI * 2);
          ctx.stroke();
          ctx.restore();
        }

        ctx.save();
        ctx.fillStyle = pal.nodeFill;
        ctx.beginPath();
        ctx.arc(x, y, r, 0, Math.PI * 2);
        ctx.fill();

        if (isOffline) {
          ctx.setLineDash([4, 3]);
          ctx.strokeStyle = pal.err;
        } else if (isPurged) {
          ctx.strokeStyle = pal.warn;
        } else {
          ctx.strokeStyle = pal.ok;
        }
        ctx.lineWidth = isHovered ? 2.2 : 1.7;
        ctx.stroke();
        ctx.restore();

        ctx.fillStyle = isOffline ? pal.muted : pal.text;
        ctx.font = '600 11px "IBM Plex Mono", ui-monospace, monospace';
        ctx.textAlign = 'center';
        ctx.textBaseline = 'middle';
        ctx.fillText(`R${relay.index + 1}`, x, y + 0.5);
      }

      // 10. Receiver Pill Card (x = 90%, y = 50%)
      const receiverLabel = currentLang === 'tr' ? 'Alıcı' : 'Receiver';
      const rLeft = receiverX - pillW / 2;
      const rTop = centerY - pillH / 2;

      if (isTransferCompleted && !isSlashed) {
        ctx.save();
        ctx.fillStyle = pal.haloOk;
        drawRoundedRect(ctx, rLeft - 4, rTop - 4, pillW + 8, pillH + 8, 22);
        ctx.fill();
        ctx.restore();
      } else if (isSlashed) {
        ctx.save();
        ctx.fillStyle = pal.haloErr;
        drawRoundedRect(ctx, rLeft - 4, rTop - 4, pillW + 8, pillH + 8, 22);
        ctx.fill();
        ctx.restore();
      }

      ctx.fillStyle = pal.nodeFill;
      ctx.strokeStyle = isSlashed
        ? pal.err
        : isTransferCompleted
          ? pal.ok
          : pal.pillBorder;
      ctx.lineWidth = isSlashed || isTransferCompleted ? 1.5 : 1.1;
      drawRoundedRect(ctx, rLeft, rTop, pillW, pillH, 18);
      ctx.fill();
      ctx.stroke();

      ctx.fillStyle = pal.text;
      ctx.font = '600 12px "Plus Jakarta Sans", system-ui, sans-serif';
      ctx.textAlign = 'center';
      ctx.textBaseline = 'middle';
      ctx.fillText(receiverLabel, receiverX, centerY + 0.5);

      rafId = window.requestAnimationFrame(draw);
    };

    rafId = window.requestAnimationFrame(draw);

    return () => {
      window.cancelAnimationFrame(rafId);
      observer.disconnect();
    };
  }, []);

  const findRelayAt = (clientX: number, clientY: number): RelayLayoutPos | null => {
    const canvas = canvasRef.current;
    if (!canvas) return null;
    const rect = canvas.getBoundingClientRect();
    const x = clientX - rect.left;
    const y = clientY - rect.top;

    for (const pos of relayPositionsRef.current) {
      const dx = x - pos.x;
      const dy = y - pos.y;
      if (dx * dx + dy * dy <= (pos.r + 7) * (pos.r + 7)) {
        return pos;
      }
    }
    return null;
  };

  const handleMouseMove = (e: React.MouseEvent<HTMLCanvasElement>) => {
    const hit = findRelayAt(e.clientX, e.clientY);
    if (hit) {
      hoveredRelayIdxRef.current = hit.relay.index;
      setHoveredRelay({ relay: hit.relay, x: hit.x, y: hit.y });
    } else {
      hoveredRelayIdxRef.current = null;
      if (hoveredRelay !== null) setHoveredRelay(null);
    }
  };

  const handleMouseLeave = () => {
    hoveredRelayIdxRef.current = null;
    setHoveredRelay(null);
  };

  const handleClick = (e: React.MouseEvent<HTMLCanvasElement>) => {
    if (stateRef.current.relays.length === 0) return;
    const hit = findRelayAt(e.clientX, e.clientY);
    if (!hit) return;

    const willDisable = hit.relay.status === 'ONLINE_STORING';
    pulsesRef.current.push({
      x: hit.x,
      y: hit.y,
      radius: hit.r,
      maxRadius: 42,
      alpha: 0.78,
      kind: willDisable ? 'err' : 'ok',
    });

    void onToggleRelay(hit.relay);
  };

  const tooltipLeft = hoveredRelay
    ? Math.min(Math.max(hoveredRelay.x, 92), Math.max(92, canvasWidth - 92))
    : 0;
  const tooltipTop = hoveredRelay
    ? hoveredRelay.y < 140
      ? hoveredRelay.y + 26
      : hoveredRelay.y - 78
    : 0;

  return (
    <div ref={containerRef} className="relative w-full select-none">
      <canvas
        ref={canvasRef}
        onMouseMove={handleMouseMove}
        onMouseLeave={handleMouseLeave}
        onClick={handleClick}
        className={`block w-full ${hoveredRelay ? 'cursor-pointer' : 'cursor-default'}`}
      />

      {hoveredRelay && (
        <div
          className="pointer-events-none absolute z-20 -translate-x-1/2 rounded-xl border border-line bg-surface px-3 py-2 text-xs text-ink shadow-lg"
          style={{ left: tooltipLeft, top: tooltipTop }}
        >
          <div className="flex items-center gap-2 whitespace-nowrap">
            <span className="font-mono font-semibold">
              R{hoveredRelay.relay.index + 1}
            </span>
            <span className="text-muted">·</span>
            <span
              className={
                hoveredRelay.relay.status === 'ONLINE_STORING'
                  ? 'font-medium text-ok'
                  : hoveredRelay.relay.status === 'OFFLINE_CRASHED'
                    ? 'font-medium text-err'
                    : 'font-medium text-warn'
              }
            >
              {getRelayStatusLabel(hoveredRelay.relay.status, lang)}
            </span>
          </div>
          <div className="mt-0.5 font-mono text-[11px] tabular-nums text-muted">
            {formatBytes(hoveredRelay.relay.stored_bytes)}
          </div>
          <div className="mt-1 whitespace-nowrap text-[11px] text-muted">
            {lang === 'tr' ? 'Durumu değiştir' : 'Toggle status'}
          </div>
        </div>
      )}
    </div>
  );
};
