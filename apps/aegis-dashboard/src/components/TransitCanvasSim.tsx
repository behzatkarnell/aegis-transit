import React, { useEffect, useMemo, useRef, useState } from 'react';
import { ChevronDown, Flame, Loader2, Play, Zap } from 'lucide-react';
import type { Translations } from '../i18n/translations';
import type { AegisSystemState, RelayNodeState } from '../types/aegis';
import { formatBytes } from '../utils/cryptoFormat';

export type QuickScenarioKind = 'transit' | 'crash4';

export interface SimTelemetryEvent {
  id: string;
  ts: string;
  level: 'info' | 'ok' | 'warn' | 'slash' | 'purge';
  message: string;
}

interface TransitCanvasSimProps {
  t: Translations;
  systemState: AegisSystemState;
  isBusy: boolean;
  activeScenario: string | null;
  events: SimTelemetryEvent[];
  onQuickScenario: (kind: QuickScenarioKind) => Promise<void>;
  onPurgeRelays: () => Promise<void>;
  onToggleRelay: (relay: RelayNodeState) => Promise<void>;
}

interface PacketParticle {
  id: number;
  segment: 's2r' | 'r2b';
  relayIdx: number;
  t: number;
  speed: number;
  color: string;
  trail: Array<{ x: number; y: number }>;
}

interface RingPulse {
  x: number;
  y: number;
  radius: number;
  maxRadius: number;
  alpha: number;
  color: string;
}

interface RelayLayoutPos {
  x: number;
  y: number;
  r: number;
  relay: RelayNodeState;
}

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

const TEN_RELAY_X_FRACS = [0.27, 0.385, 0.5, 0.615, 0.73];

export const TransitCanvasSim: React.FC<TransitCanvasSimProps> = ({
  t,
  systemState,
  isBusy,
  activeScenario,
  events,
  onQuickScenario,
  onPurgeRelays,
  onToggleRelay,
}) => {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const containerRef = useRef<HTMLDivElement | null>(null);

  const stateRef = useRef<AegisSystemState>(systemState);
  stateRef.current = systemState;

  const tRef = useRef<Translations>(t);
  tRef.current = t;

  const hoveredRelayIdxRef = useRef<number | null>(null);
  const relayPositionsRef = useRef<RelayLayoutPos[]>([]);
  const particlesRef = useRef<PacketParticle[]>([]);
  const pulsesRef = useRef<RingPulse[]>([]);
  const nextParticleIdRef = useRef<number>(1);
  const lastSessionSigRef = useRef<string>('');
  const lastFraudSigRef = useRef<string>('');
  const lastPurgeSigRef = useRef<boolean>(false);

  const [canvasWidth, setCanvasWidth] = useState<number>(800);
  const [eventsOpen, setEventsOpen] = useState<boolean>(true);
  const [hoveredRelay, setHoveredRelay] = useState<{
    relay: RelayNodeState;
    x: number;
    y: number;
  } | null>(null);

  const totalRelays = systemState.relays.length || 10;
  const onlineRelayCount = useMemo(
    () =>
      systemState.relays.length > 0
        ? systemState.relays.filter((r) => r.status !== 'OFFLINE_CRASHED').length
        : 10,
    [systemState.relays]
  );

  // Trigger clean particle bursts & ring pulses on real backend events
  useEffect(() => {
    const sess = systemState.session;
    const fraud = systemState.last_fraud_proof;
    const purged =
      Boolean(sess?.purge_executed) ||
      systemState.relays.some((r) => r.status === 'ZEROIZED_PURGED');

    const sessSig = sess ? `${sess.session_id}:${sess.total_chunks}:${sess.completed}` : '';
    if (sessSig && sessSig !== lastSessionSigRef.current) {
      lastSessionSigRef.current = sessSig;
      const relays = systemState.relays;
      const alive = relays.filter((r) => r.status !== 'OFFLINE_CRASHED');
      for (let i = 0; i < 16; i += 1) {
        const target = alive.length > 0 ? alive[i % alive.length].index : i % 10;
        particlesRef.current.push({
          id: nextParticleIdRef.current++,
          segment: i % 2 === 0 ? 's2r' : 'r2b',
          relayIdx: target,
          t: (i % 4) * 0.1,
          speed: 0.012 + Math.random() * 0.006,
          color: sess?.error ? '#F43F5E' : '#10B981',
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
          y: canvas.clientHeight * 0.5,
          radius: 18,
          maxRadius: 72,
          alpha: 0.8,
          color: '#F43F5E',
        });
      }
    }

    if (purged && !lastPurgeSigRef.current) {
      lastPurgeSigRef.current = true;
      for (const pos of relayPositionsRef.current) {
        pulsesRef.current.push({
          x: pos.x,
          y: pos.y,
          radius: 12,
          maxRadius: 42,
          alpha: 0.75,
          color: '#F59E0B',
        });
      }
    } else if (!purged) {
      lastPurgeSigRef.current = false;
    }
  }, [systemState.session, systemState.last_fraud_proof, systemState.relays]);

  // 60 FPS Canvas Render Loop
  useEffect(() => {
    const canvas = canvasRef.current;
    const container = containerRef.current;
    if (!canvas || !container) return;

    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    let width = container.clientWidth;
    let height = 360;

    const resize = () => {
      if (!container || !canvas) return;
      width = Math.max(300, container.clientWidth);
      height = width < 640 ? 300 : 360;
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

    const render = () => {
      frame += 1;
      const st = stateRef.current;
      const labels = tRef.current;
      const relays = st.relays;

      // Pure flat matte card background
      ctx.fillStyle = '#111113';
      ctx.fillRect(0, 0, width, height);

      const isMobile = width < 560;
      const endpointR = isMobile ? 18 : 22;
      const relayR = isMobile ? 12 : 14;
      const centerY = height * 0.5;
      const senderX = width * 0.1;
      const receiverX = width * 0.9;

      // Build fallback 10 relays if backend hasn't populated yet
      const relayList: RelayNodeState[] =
        relays.length > 0
          ? relays
          : Array.from({ length: 10 }, (_, idx) => ({
              index: idx,
              relay_id: `relay-${idx + 1}`,
              label: `R${idx + 1}`,
              status: 'ONLINE_STORING',
              shard_index: idx,
              stored_bytes: 0,
              purge_committed: false,
            }));

      // Balanced 2-row x 5-column Constellation Geometry
      const positions: RelayLayoutPos[] = [];
      const row0Y = height * 0.3;
      const row1Y = height * 0.7;

      if (relayList.length === 10) {
        relayList.forEach((relay, idx) => {
          const row = idx < 5 ? 0 : 1;
          const col = idx % 5;
          const rx = width * TEN_RELAY_X_FRACS[col];
          const ry = row === 0 ? row0Y : row1Y;
          positions.push({ x: rx, y: ry, r: relayR, relay });
        });
      } else {
        const colsPerRow = Math.max(1, Math.ceil(relayList.length / 2));
        relayList.forEach((relay, idx) => {
          const row = idx < colsPerRow ? 0 : 1;
          const col = idx < colsPerRow ? idx : idx - colsPerRow;
          const frac =
            colsPerRow === 1 ? 0.5 : 0.27 + (col / (colsPerRow - 1)) * (0.73 - 0.27);
          const rx = width * frac;
          const ry = row === 0 ? row0Y : row1Y;
          positions.push({ x: rx, y: ry, r: relayR, relay });
        });
      }
      relayPositionsRef.current = positions;

      const isTransferActive = Boolean(st.session?.active);
      const isTransferCompleted = Boolean(st.session?.completed && !st.session?.error);

      // Spawn subtle flowing packet dots
      const spawnEvery = isTransferActive ? 10 : 28;
      if (frame % spawnEvery === 0) {
        const alive = positions.filter((p) => p.relay.status === 'ONLINE_STORING');
        if (alive.length > 0) {
          const target = alive[((frame / spawnEvery) | 0) % alive.length];
          particlesRef.current.push({
            id: nextParticleIdRef.current++,
            segment: ((frame / spawnEvery) | 0) % 2 === 0 ? 's2r' : 'r2b',
            relayIdx: target.relay.index,
            t: 0,
            speed: isTransferActive ? 0.014 : 0.0085,
            color: st.settlement?.status === 'DisputedSlashed' ? '#F43F5E' : '#10B981',
            trail: [],
          });
        }
      }

      // Draw restrained quadratic Bezier links: Sender -> Relay -> Receiver
      for (const pos of positions) {
        const isCrashed = pos.relay.status === 'OFFLINE_CRASHED';
        const isPurged = pos.relay.status === 'ZEROIZED_PURGED';
        const isHovered = hoveredRelayIdxRef.current === pos.relay.index;

        ctx.save();
        if (isCrashed) {
          ctx.setLineDash([4, 4]);
          ctx.strokeStyle = isHovered ? 'rgba(244, 63, 94, 0.5)' : 'rgba(244, 63, 94, 0.22)';
          ctx.lineWidth = 1;
        } else if (isPurged) {
          ctx.setLineDash([2, 4]);
          ctx.strokeStyle = isHovered ? 'rgba(245, 158, 11, 0.55)' : 'rgba(245, 158, 11, 0.24)';
          ctx.lineWidth = 1;
        } else if (isHovered || isTransferActive) {
          ctx.strokeStyle = 'rgba(16, 185, 129, 0.36)';
          ctx.lineWidth = isHovered ? 1.6 : 1.25;
        } else {
          ctx.strokeStyle = 'rgba(255, 255, 255, 0.08)';
          ctx.lineWidth = 1;
        }

        const sStartX = senderX + endpointR + 4;
        const rLeftX = pos.x - pos.r - 3;
        const sCtrlX = sStartX + (rLeftX - sStartX) * 0.4;

        ctx.beginPath();
        ctx.moveTo(sStartX, centerY);
        ctx.quadraticCurveTo(sCtrlX, centerY, rLeftX, pos.y);
        ctx.stroke();

        const rRightX = pos.x + pos.r + 3;
        const rxEndX = receiverX - endpointR - 4;
        const rCtrlX = rxEndX - (rxEndX - rRightX) * 0.4;

        ctx.beginPath();
        ctx.moveTo(rRightX, pos.y);
        ctx.quadraticCurveTo(rCtrlX, centerY, rxEndX, centerY);
        ctx.stroke();
        ctx.restore();
      }

      // Update & draw packet particles with short clean trails
      const aliveParticles: PacketParticle[] = [];
      for (const p of particlesRef.current) {
        p.t += p.speed;
        if (p.t >= 1) continue;

        const target = positions.find((pos) => pos.relay.index === p.relayIdx);
        if (!target || target.relay.status === 'OFFLINE_CRASHED') continue;

        const sStartX = senderX + endpointR + 4;
        const rLeftX = target.x - target.r - 3;
        const rRightX = target.x + target.r + 3;
        const rxEndX = receiverX - endpointR - 4;

        const pt =
          p.segment === 's2r'
            ? quadBezier(
                sStartX,
                centerY,
                sStartX + (rLeftX - sStartX) * 0.4,
                centerY,
                rLeftX,
                target.y,
                p.t
              )
            : quadBezier(
                rRightX,
                target.y,
                rxEndX - (rxEndX - rRightX) * 0.4,
                centerY,
                rxEndX,
                centerY,
                p.t
              );

        p.trail.push({ x: pt.x, y: pt.y });
        if (p.trail.length > 7) p.trail.shift();

        for (let k = 0; k < p.trail.length - 1; k += 1) {
          const alpha = ((k + 1) / p.trail.length) * 0.45;
          ctx.strokeStyle =
            p.color === '#F43F5E'
              ? `rgba(244, 63, 94, ${alpha})`
              : `rgba(16, 185, 129, ${alpha})`;
          ctx.lineWidth = 1.6;
          ctx.beginPath();
          ctx.moveTo(p.trail[k].x, p.trail[k].y);
          ctx.lineTo(p.trail[k + 1].x, p.trail[k + 1].y);
          ctx.stroke();
        }

        ctx.fillStyle = p.color;
        ctx.beginPath();
        ctx.arc(pt.x, pt.y, 2.5, 0, Math.PI * 2);
        ctx.fill();

        aliveParticles.push(p);
      }
      particlesRef.current = aliveParticles;

      // Update & draw ring pulses
      const nextPulses: RingPulse[] = [];
      for (const pulse of pulsesRef.current) {
        pulse.radius += (pulse.maxRadius - pulse.radius) * 0.09 + 0.8;
        pulse.alpha *= 0.93;
        if (pulse.alpha > 0.04 && pulse.radius < pulse.maxRadius) {
          ctx.save();
          ctx.strokeStyle = pulse.color;
          ctx.globalAlpha = pulse.alpha;
          ctx.lineWidth = 1.5;
          ctx.beginPath();
          ctx.arc(pulse.x, pulse.y, pulse.radius, 0, Math.PI * 2);
          ctx.stroke();
          ctx.restore();
          nextPulses.push(pulse);
        }
      }
      pulsesRef.current = nextPulses;

      // Draw Sender Node (10%, 50%)
      if (isTransferActive) {
        const haloAlpha = 0.14 + Math.sin(frame * 0.08) * 0.08;
        ctx.fillStyle = `rgba(16, 185, 129, ${haloAlpha})`;
        ctx.beginPath();
        ctx.arc(senderX, centerY, endpointR + 8, 0, Math.PI * 2);
        ctx.fill();
      }
      ctx.fillStyle = '#18181B';
      ctx.strokeStyle = isTransferActive ? '#10B981' : 'rgba(255, 255, 255, 0.22)';
      ctx.lineWidth = 1.5;
      ctx.beginPath();
      ctx.arc(senderX, centerY, endpointR, 0, Math.PI * 2);
      ctx.fill();
      ctx.stroke();

      ctx.fillStyle = '#FAFAFA';
      ctx.beginPath();
      ctx.arc(senderX, centerY, 4, 0, Math.PI * 2);
      ctx.fill();

      ctx.textAlign = 'center';
      ctx.fillStyle = '#F4F4F5';
      ctx.font = '500 12px "Inter", system-ui, sans-serif';
      ctx.fillText(labels.swarm.senderNode, senderX, centerY + endpointR + 18);
      ctx.fillStyle = '#71717A';
      ctx.font = '400 11px "JetBrains Mono", monospace';
      ctx.fillText('ML-KEM-768', senderX, centerY + endpointR + 34);

      // Draw 10 Relay Nodes
      for (const pos of positions) {
        const { x, y, r, relay } = pos;
        const isCrashed = relay.status === 'OFFLINE_CRASHED';
        const isPurged = relay.status === 'ZEROIZED_PURGED';
        const isHovered = hoveredRelayIdxRef.current === relay.index;

        if (isHovered) {
          ctx.strokeStyle = 'rgba(255, 255, 255, 0.35)';
          ctx.lineWidth = 1.2;
          ctx.beginPath();
          ctx.arc(x, y, r + 4, 0, Math.PI * 2);
          ctx.stroke();
        }

        ctx.fillStyle = isCrashed ? '#1F0D12' : isPurged ? '#1F180B' : '#0D1F18';
        ctx.strokeStyle = isCrashed ? '#F43F5E' : isPurged ? '#F59E0B' : '#10B981';
        ctx.lineWidth = isHovered ? 2 : 1.4;
        ctx.beginPath();
        ctx.arc(x, y, r, 0, Math.PI * 2);
        ctx.fill();
        ctx.stroke();

        if (isCrashed) {
          ctx.strokeStyle = '#F43F5E';
          ctx.lineWidth = 1.6;
          ctx.beginPath();
          ctx.moveTo(x - 4.5, y - 4.5);
          ctx.lineTo(x + 4.5, y + 4.5);
          ctx.moveTo(x + 4.5, y - 4.5);
          ctx.lineTo(x - 4.5, y + 4.5);
          ctx.stroke();
        } else if (isPurged) {
          ctx.fillStyle = '#F59E0B';
          ctx.font = '600 10px "JetBrains Mono", monospace';
          ctx.textAlign = 'center';
          ctx.fillText('00', x, y + 3.5);
        } else {
          ctx.fillStyle = '#10B981';
          ctx.beginPath();
          ctx.arc(x, y, 3.2, 0, Math.PI * 2);
          ctx.fill();
        }

        // Centered short R1..R10 label cleanly underneath with background halo
        const shortLabel = `R${relay.index + 1}`;
        const labelY = y + r + 14;
        ctx.font = '500 12px "JetBrains Mono", monospace';
        ctx.textAlign = 'center';
        ctx.lineJoin = 'round';
        ctx.lineWidth = 4;
        ctx.strokeStyle = '#111113';
        ctx.strokeText(shortLabel, x, labelY);
        ctx.fillStyle = isCrashed ? '#FDA4AF' : isPurged ? '#FCD34D' : '#A1A1AA';
        ctx.fillText(shortLabel, x, labelY);
      }

      // Draw Receiver Node (90%, 50%)
      if (isTransferCompleted) {
        ctx.fillStyle = 'rgba(16, 185, 129, 0.12)';
        ctx.beginPath();
        ctx.arc(receiverX, centerY, endpointR + 7, 0, Math.PI * 2);
        ctx.fill();
      }
      ctx.fillStyle = '#18181B';
      ctx.strokeStyle =
        st.settlement?.status === 'DisputedSlashed'
          ? '#F43F5E'
          : isTransferCompleted
            ? '#10B981'
            : 'rgba(255, 255, 255, 0.22)';
      ctx.lineWidth = 1.5;
      ctx.beginPath();
      ctx.arc(receiverX, centerY, endpointR, 0, Math.PI * 2);
      ctx.fill();
      ctx.stroke();

      ctx.fillStyle =
        st.settlement?.status === 'DisputedSlashed' ? '#F43F5E' : '#10B981';
      ctx.beginPath();
      ctx.arc(receiverX, centerY, 4, 0, Math.PI * 2);
      ctx.fill();

      ctx.textAlign = 'center';
      ctx.fillStyle = '#F4F4F5';
      ctx.font = '500 12px "Inter", system-ui, sans-serif';
      ctx.fillText(labels.swarm.receiverNode, receiverX, centerY + endpointR + 18);
      ctx.fillStyle = '#71717A';
      ctx.font = '400 11px "JetBrains Mono", monospace';
      ctx.fillText('BLAKE3', receiverX, centerY + endpointR + 34);

      rafId = window.requestAnimationFrame(render);
    };

    rafId = window.requestAnimationFrame(render);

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
      if (dx * dx + dy * dy <= (pos.r + 8) * (pos.r + 8)) {
        return pos;
      }
    }
    return null;
  };

  const handleCanvasMove = (e: React.MouseEvent<HTMLCanvasElement>) => {
    const hit = findRelayAt(e.clientX, e.clientY);
    if (hit) {
      hoveredRelayIdxRef.current = hit.relay.index;
      setHoveredRelay({ relay: hit.relay, x: hit.x, y: hit.y });
    } else {
      hoveredRelayIdxRef.current = null;
      if (hoveredRelay !== null) setHoveredRelay(null);
    }
  };

  const handleCanvasClick = (e: React.MouseEvent<HTMLCanvasElement>) => {
    if (isBusy) return;
    const hit = findRelayAt(e.clientX, e.clientY);
    if (!hit) return;

    const willCrash = hit.relay.status === 'ONLINE_STORING';
    pulsesRef.current.push({
      x: hit.x,
      y: hit.y,
      radius: hit.r,
      maxRadius: 40,
      alpha: 0.75,
      color: willCrash ? '#F43F5E' : '#10B981',
    });
    void onToggleRelay(hit.relay);
  };

  const clampedTooltipLeft = hoveredRelay
    ? Math.min(Math.max(hoveredRelay.x, 96), Math.max(96, canvasWidth - 96))
    : 0;

  return (
    <section className="overflow-hidden rounded-xl border border-white/[0.08] bg-[#111113]">
      {/* Header Bar */}
      <div className="flex flex-col gap-4 border-b border-white/[0.06] px-6 py-4 lg:flex-row lg:items-center lg:justify-between">
        <div>
          <h2 className="text-sm font-semibold text-zinc-100">{t.swarm.topologyTitle}</h2>
          <p className="mt-0.5 text-xs text-zinc-400">
            <span className="font-mono tabular-nums text-emerald-400">
              {onlineRelayCount}/{totalRelays}
            </span>{' '}
            {t.swarm.stateOnline.toLowerCase()} · {t.sim.clickRelayHint}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            disabled={isBusy}
            onClick={() => void onQuickScenario('transit')}
            className="inline-flex items-center gap-1.5 rounded-lg bg-[#FAFAFA] px-3 py-1.5 text-xs font-medium text-[#09090B] transition hover:bg-white/90 disabled:cursor-not-allowed disabled:opacity-40"
          >
            {isBusy && activeScenario === 'transit' ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin" />
            ) : (
              <Play className="h-3.5 w-3.5" />
            )}
            <span>
              {isBusy && activeScenario === 'transit'
                ? t.sim.runningLabel
                : t.sim.btnLiveTransit}
            </span>
          </button>

          <button
            type="button"
            disabled={isBusy}
            onClick={() => void onQuickScenario('crash4')}
            className="inline-flex items-center gap-1.5 rounded-lg border border-white/[0.08] bg-[#18181B] px-3 py-1.5 text-xs font-medium text-zinc-200 transition hover:bg-white/[0.06] disabled:cursor-not-allowed disabled:opacity-40"
          >
            {isBusy && activeScenario === 'crash4' ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin text-amber-400" />
            ) : (
              <Zap className="h-3.5 w-3.5 text-amber-400" />
            )}
            <span>
              {isBusy && activeScenario === 'crash4' ? t.sim.runningLabel : t.sim.btnCrashSim}
            </span>
          </button>

          <button
            type="button"
            disabled={isBusy}
            onClick={() => void onPurgeRelays()}
            className="inline-flex items-center gap-1.5 rounded-lg border border-white/[0.08] bg-[#18181B] px-3 py-1.5 text-xs font-medium text-zinc-200 transition hover:bg-white/[0.06] disabled:cursor-not-allowed disabled:opacity-40"
          >
            {isBusy && activeScenario === 'purge' ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin text-emerald-400" />
            ) : (
              <Flame className="h-3.5 w-3.5 text-zinc-400" />
            )}
            <span>
              {isBusy && activeScenario === 'purge'
                ? t.sim.runningLabel
                : t.sim.btnZeroizeWave}
            </span>
          </button>
        </div>
      </div>

      {/* Constellation Canvas */}
      <div ref={containerRef} className="relative w-full select-none bg-[#111113]">
        <canvas
          ref={canvasRef}
          onMouseMove={handleCanvasMove}
          onMouseLeave={() => {
            hoveredRelayIdxRef.current = null;
            setHoveredRelay(null);
          }}
          onClick={handleCanvasClick}
          className={`block w-full ${hoveredRelay ? 'cursor-pointer' : 'cursor-default'}`}
        />

        {hoveredRelay && (
          <div
            className="pointer-events-none absolute z-20 -translate-x-1/2 rounded-lg border border-white/10 bg-[#18181B]/95 px-3 py-2 text-xs text-zinc-100 shadow-xl"
            style={{
              left: clampedTooltipLeft,
              top: hoveredRelay.y < 110 ? hoveredRelay.y + 26 : hoveredRelay.y - 68,
            }}
          >
            <div className="flex items-center gap-2 font-medium">
              <span className="font-mono">R{hoveredRelay.relay.index + 1}</span>
              <span
                className={`text-xs ${
                  hoveredRelay.relay.status === 'ONLINE_STORING'
                    ? 'text-emerald-400'
                    : hoveredRelay.relay.status === 'OFFLINE_CRASHED'
                      ? 'text-rose-400'
                      : 'text-amber-400'
                }`}
              >
                {hoveredRelay.relay.status === 'ONLINE_STORING'
                  ? t.swarm.stateOnline
                  : hoveredRelay.relay.status === 'OFFLINE_CRASHED'
                    ? t.swarm.stateOffline
                    : t.swarm.statePurged}
              </span>
            </div>
            <div className="mt-0.5 font-mono text-xs text-zinc-400 tabular-nums">
              {formatBytes(hoveredRelay.relay.stored_bytes)}
            </div>
            <div className="mt-1 text-xs text-zinc-400">
              {hoveredRelay.relay.status === 'ONLINE_STORING'
                ? t.sim.hoverClickToCrash
                : t.sim.hoverClickToRestore}
            </div>
          </div>
        )}
      </div>

      {/* Compact Collapsible Live Event Strip (max 3 latest events) */}
      <div className="border-t border-white/[0.06] bg-[#0D0D0F] px-6 py-3">
        <button
          type="button"
          onClick={() => setEventsOpen((v) => !v)}
          className="flex w-full items-center justify-between text-xs font-medium text-zinc-400 transition hover:text-zinc-200"
        >
          <span>{t.sim.recorderTitle}</span>
          <ChevronDown
            className={`h-3.5 w-3.5 text-zinc-500 transition-transform ${
              eventsOpen ? 'rotate-180' : ''
            }`}
          />
        </button>

        {eventsOpen && (
          <div className="mt-2 space-y-1.5">
            {events.slice(0, 3).map((ev) => {
              const dotColor =
                ev.level === 'ok'
                  ? 'bg-emerald-400'
                  : ev.level === 'slash'
                    ? 'bg-rose-400'
                    : ev.level === 'warn' || ev.level === 'purge'
                      ? 'bg-amber-400'
                      : 'bg-zinc-500';
              return (
                <div key={ev.id} className="flex items-center gap-2.5 text-xs">
                  <span className={`h-1.5 w-1.5 shrink-0 rounded-full ${dotColor}`} />
                  <span className="shrink-0 font-mono text-[11px] tabular-nums text-zinc-500">
                    {ev.ts}
                  </span>
                  <span className="truncate text-zinc-300">{ev.message}</span>
                </div>
              );
            })}
          </div>
        )}
      </div>
    </section>
  );
};
