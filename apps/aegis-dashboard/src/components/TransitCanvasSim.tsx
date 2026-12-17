import React, { useEffect, useMemo, useRef, useState } from 'react';
import { Flame, Gavel, Loader2, Play, Zap } from 'lucide-react';
import type { Translations } from '../i18n/translations';
import type { AegisSystemState, RelayNodeState } from '../types/aegis';
import { formatBytes, truncateHash } from '../utils/cryptoFormat';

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
  onSimulateFraud: () => Promise<void>;
  onPurgeRelays: () => Promise<void>;
  onToggleRelay: (relay: RelayNodeState) => Promise<void>;
}

interface PacketParticle {
  id: number;
  segment: 's2m' | 'm2r' | 'r2b' | 'slash';
  relayIdx: number;
  t: number;
  speed: number;
  color: string;
  poisoned: boolean;
  size: number;
  trail: Array<{ x: number; y: number }>;
}

interface Shockwave {
  x: number;
  y: number;
  radius: number;
  maxRadius: number;
  alpha: number;
  color: string;
  label?: string;
}

interface Spark {
  x: number;
  y: number;
  vx: number;
  vy: number;
  life: number;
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

export const TransitCanvasSim: React.FC<TransitCanvasSimProps> = ({
  t,
  systemState,
  isBusy,
  activeScenario,
  events,
  onQuickScenario,
  onSimulateFraud,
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
  const shockwavesRef = useRef<Shockwave[]>([]);
  const sparksRef = useRef<Spark[]>([]);
  const nextParticleIdRef = useRef<number>(1);
  const lastSessionSigRef = useRef<string>('');
  const lastFraudSigRef = useRef<string>('');
  const lastPurgeSigRef = useRef<boolean>(false);

  const [hoveredRelay, setHoveredRelay] = useState<{
    relay: RelayNodeState;
    x: number;
    y: number;
  } | null>(null);

  const onlineRelayCount = useMemo(
    () => systemState.relays.filter((r) => r.status === 'ONLINE_STORING').length,
    [systemState.relays]
  );

  // Trigger particle bursts & shockwaves when real backend state changes
  useEffect(() => {
    const sess = systemState.session;
    const fraud = systemState.last_fraud_proof;
    const purged = Boolean(sess?.purge_executed) || systemState.relays.some((r) => r.status === 'ZEROIZED_PURGED');

    const sessSig = sess ? `${sess.session_id}:${sess.total_chunks}:${sess.completed}` : '';
    if (sessSig && sessSig !== lastSessionSigRef.current) {
      lastSessionSigRef.current = sessSig;
      const relays = systemState.relays;
      for (let i = 0; i < 24; i += 1) {
        const onlineList = relays.filter((r) => r.status !== 'OFFLINE_CRASHED');
        const target = onlineList.length > 0 ? onlineList[i % onlineList.length].index : i % 10;
        particlesRef.current.push({
          id: nextParticleIdRef.current++,
          segment: i % 3 === 0 ? 's2m' : i % 3 === 1 ? 'm2r' : 'r2b',
          relayIdx: target,
          t: (i % 5) * 0.08,
          speed: 0.011 + Math.random() * 0.008,
          color: sess?.error ? '#EF4444' : '#4ADE80',
          poisoned: Boolean(sess?.error && i % 4 === 0),
          size: 3.4,
          trail: [],
        });
      }
    }

    const fraudSig = fraud ? `${fraud.session_id}:${fraud.corrupted_chunk_idx}:${fraud.block_height ?? 0}` : '';
    if (fraudSig && fraudSig !== lastFraudSigRef.current) {
      lastFraudSigRef.current = fraudSig;
      for (let i = 0; i < 12; i += 1) {
        particlesRef.current.push({
          id: nextParticleIdRef.current++,
          segment: 'slash',
          relayIdx: 0,
          t: i * 0.05,
          speed: 0.018,
          color: '#EF4444',
          poisoned: true,
          size: 4.2,
          trail: [],
        });
      }
      const canvas = canvasRef.current;
      if (canvas) {
        const w = canvas.clientWidth;
        const h = canvas.clientHeight;
        shockwavesRef.current.push({
          x: w * 0.5,
          y: h * 0.84,
          radius: 10,
          maxRadius: 180,
          alpha: 0.95,
          color: '#EF4444',
          label: `SLASHED #${fraud?.corrupted_chunk_idx ?? 0}`,
        });
      }
    }

    if (purged && !lastPurgeSigRef.current) {
      lastPurgeSigRef.current = true;
      for (const pos of relayPositionsRef.current) {
        shockwavesRef.current.push({
          x: pos.x,
          y: pos.y,
          radius: 8,
          maxRadius: 56,
          alpha: 0.9,
          color: '#FF4F17',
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
    let height = 340;

    const resize = () => {
      if (!container || !canvas) return;
      width = Math.max(320, container.clientWidth);
      height = width < 640 ? 310 : 350;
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
      const totalRelays = Math.max(1, relays.length || 10);

      // Matte Obsidian Canvas Surface
      ctx.fillStyle = '#0B0B0C';
      ctx.fillRect(0, 0, width, height);

      // Subtle architectural coordinate grid
      ctx.strokeStyle = 'rgba(255,255,255,0.032)';
      ctx.lineWidth = 1;
      for (let gx = 0; gx < width; gx += 36) {
        ctx.beginPath();
        ctx.moveTo(gx, 0);
        ctx.lineTo(gx, height);
        ctx.stroke();
      }
      for (let gy = 0; gy < height; gy += 36) {
        ctx.beginPath();
        ctx.moveTo(0, gy);
        ctx.lineTo(width, gy);
        ctx.stroke();
      }

      // Corner optical fiducials
      ctx.strokeStyle = '#34343C';
      ctx.lineWidth = 1;
      const corners = [
        [10, 10, 1, 1],
        [width - 10, 10, -1, 1],
        [10, height - 10, 1, -1],
        [width - 10, height - 10, -1, -1],
      ];
      for (const [cx, cy, dx, dy] of corners) {
        ctx.beginPath();
        ctx.moveTo(cx, cy + dy * 10);
        ctx.lineTo(cx, cy);
        ctx.lineTo(cx + dx * 10, cy);
        ctx.stroke();
      }

      // Key Node Coordinates
      const mainY = height * 0.41;
      const senderX = width * 0.11;
      const mailboxX = width * 0.30;
      const swarmCenterX = width * 0.58;
      const receiverX = width * 0.88;
      const ledgerX = width * 0.50;
      const ledgerY = height * 0.85;

      // Compute Relay Nodes in staggered dual-arc constellation
      const positions: RelayLayoutPos[] = [];
      const fallbackRelays: RelayNodeState[] =
        relays.length > 0
          ? relays
          : Array.from({ length: 10 }, (_, idx) => ({
              index: idx,
              relay_id: `relay-${idx + 1}`,
              label: `R-${String(idx + 1).padStart(2, '0')}`,
              status: 'ONLINE_STORING',
              shard_index: idx,
              stored_bytes: 0,
              purge_committed: false,
            }));

      const cols = totalRelays > 8 ? 2 : 1;
      const perCol = Math.ceil(fallbackRelays.length / cols);
      const colSpread = width < 640 ? 48 : 82;
      const rowTop = 44;
      const rowBottom = height * 0.68;

      fallbackRelays.forEach((relay, idx) => {
        const col = cols === 2 ? idx % 2 : 0;
        const row = cols === 2 ? Math.floor(idx / 2) : idx;
        const rowsInThisCol = cols === 2 ? Math.ceil((fallbackRelays.length - col) / 2) : fallbackRelays.length;
        const tY = rowsInThisCol <= 1 ? 0.5 : row / (Math.max(1, perCol - 1));
        const rx = swarmCenterX + (col === 0 ? -colSpread * 0.65 : colSpread * 0.72);
        const ry = rowTop + tY * (rowBottom - rowTop) + (col === 1 ? 12 : -6);
        positions.push({ x: rx, y: ry, r: width < 640 ? 11 : 13, relay });
      });
      relayPositionsRef.current = positions;

      // Spawn ambient carrier packets periodically
      const spawnRate = st.session?.active ? 5 : 22;
      if (frame % spawnRate === 0) {
        const alive = positions.filter((p) => p.relay.status !== 'OFFLINE_CRASHED');
        const target = alive.length > 0 ? alive[(frame / spawnRate) % alive.length | 0] : positions[0];
        if (target) {
          const segRoll = (frame / spawnRate) % 3;
          const segment: PacketParticle['segment'] =
            segRoll === 0 ? 's2m' : segRoll === 1 ? 'm2r' : 'r2b';
          const isSlashed = st.settlement?.status === 'DisputedSlashed';
          particlesRef.current.push({
            id: nextParticleIdRef.current++,
            segment,
            relayIdx: target.relay.index,
            t: 0,
            speed: st.session?.completed ? 0.011 : 0.0085,
            color: isSlashed
              ? '#EF4444'
              : target.relay.status === 'ZEROIZED_PURGED'
                ? '#FF4F17'
                : st.session?.completed
                  ? '#4ADE80'
                  : '#FF4F17',
            poisoned: false,
            size: 2.6,
            trail: [],
          });
        }
      }

      // Draw Link: Sender -> Blind Mailbox
      ctx.save();
      ctx.setLineDash([4, 5]);
      ctx.lineDashOffset = -frame * 0.35;
      ctx.strokeStyle = '#3B3B45';
      ctx.lineWidth = 1.4;
      ctx.beginPath();
      ctx.moveTo(senderX + 26, mainY);
      ctx.lineTo(mailboxX - 24, mainY);
      ctx.stroke();
      ctx.restore();

      // Draw Links: Mailbox -> Relay -> Receiver
      for (const pos of positions) {
        const isCrashed = pos.relay.status === 'OFFLINE_CRASHED';
        const isPurged = pos.relay.status === 'ZEROIZED_PURGED';
        const isHovered = hoveredRelayIdxRef.current === pos.relay.index;

        ctx.save();
        if (isCrashed) {
          ctx.setLineDash([3, 4]);
          ctx.strokeStyle = 'rgba(239, 68, 68, 0.28)';
          ctx.lineWidth = 1;
        } else if (isPurged) {
          ctx.setLineDash([2, 4]);
          ctx.strokeStyle = isHovered ? 'rgba(255, 79, 23, 0.7)' : 'rgba(255, 79, 23, 0.26)';
          ctx.lineWidth = 1.1;
        } else {
          ctx.strokeStyle = isHovered ? 'rgba(244, 243, 238, 0.6)' : 'rgba(158, 156, 149, 0.22)';
          ctx.lineWidth = isHovered ? 1.5 : 1;
        }

        // Mailbox -> Relay
        ctx.beginPath();
        ctx.moveTo(mailboxX + 20, mainY);
        ctx.quadraticCurveTo((mailboxX + pos.x) * 0.5, mainY * 0.8 + pos.y * 0.2, pos.x - pos.r, pos.y);
        ctx.stroke();

        // Relay -> Receiver
        ctx.beginPath();
        ctx.moveTo(pos.x + pos.r, pos.y);
        ctx.quadraticCurveTo((pos.x + receiverX) * 0.5, pos.y * 0.2 + mainY * 0.8, receiverX - 24, mainY);
        ctx.stroke();
        ctx.restore();
      }

      // Draw Control Plane Links: Sender -> Ledger & Receiver -> Ledger
      ctx.save();
      ctx.setLineDash([2, 4]);
      ctx.strokeStyle =
        st.settlement?.status === 'DisputedSlashed' ? 'rgba(239,68,68,0.55)' : 'rgba(245,158,11,0.28)';
      ctx.lineWidth = 1.1;
      ctx.beginPath();
      ctx.moveTo(senderX, mainY + 26);
      ctx.quadraticCurveTo(senderX + 20, ledgerY, ledgerX - 110, ledgerY);
      ctx.stroke();

      ctx.beginPath();
      ctx.moveTo(receiverX, mainY + 26);
      ctx.quadraticCurveTo(receiverX - 20, ledgerY, ledgerX + 110, ledgerY);
      ctx.stroke();
      ctx.restore();

      // Update & Draw Packet Particles with fading trails
      const aliveParticles: PacketParticle[] = [];
      for (const p of particlesRef.current) {
        p.t += p.speed;
        if (p.t >= 1) continue;

        let pt = { x: 0, y: 0 };
        if (p.segment === 's2m') {
          pt = {
            x: senderX + 26 + (mailboxX - 24 - (senderX + 26)) * p.t,
            y: mainY,
          };
        } else if (p.segment === 'm2r') {
          const target = positions.find((pos) => pos.relay.index === p.relayIdx) ?? positions[0];
          if (!target || target.relay.status === 'OFFLINE_CRASHED') continue;
          pt = quadBezier(
            mailboxX + 20,
            mainY,
            (mailboxX + target.x) * 0.5,
            mainY * 0.8 + target.y * 0.2,
            target.x - target.r,
            target.y,
            p.t
          );
        } else if (p.segment === 'r2b') {
          const target = positions.find((pos) => pos.relay.index === p.relayIdx) ?? positions[0];
          if (!target || target.relay.status === 'OFFLINE_CRASHED') continue;
          pt = quadBezier(
            target.x + target.r,
            target.y,
            (target.x + receiverX) * 0.5,
            target.y * 0.2 + mainY * 0.8,
            receiverX - 24,
            mainY,
            p.t
          );
        } else {
          pt = quadBezier(receiverX, mainY + 26, receiverX - 40, ledgerY, ledgerX + 95, ledgerY, p.t);
        }

        p.trail.push({ x: pt.x, y: pt.y });
        if (p.trail.length > 9) p.trail.shift();

        // Trail
        for (let k = 0; k < p.trail.length - 1; k += 1) {
          const alpha = ((k + 1) / p.trail.length) * 0.55;
          ctx.strokeStyle = p.poisoned
            ? `rgba(239, 68, 68, ${alpha})`
            : p.color === '#4ADE80'
              ? `rgba(74, 222, 128, ${alpha})`
              : `rgba(255, 79, 23, ${alpha})`;
          ctx.lineWidth = p.size * 0.65;
          ctx.beginPath();
          ctx.moveTo(p.trail[k].x, p.trail[k].y);
          ctx.lineTo(p.trail[k + 1].x, p.trail[k + 1].y);
          ctx.stroke();
        }

        // Particle core
        ctx.fillStyle = p.poisoned ? '#EF4444' : p.color;
        ctx.beginPath();
        ctx.arc(pt.x, pt.y, p.size, 0, Math.PI * 2);
        ctx.fill();

        aliveParticles.push(p);
      }
      particlesRef.current = aliveParticles;

      // Update & Draw Shockwaves
      const nextWaves: Shockwave[] = [];
      for (const sw of shockwavesRef.current) {
        sw.radius += (sw.maxRadius - sw.radius) * 0.09 + 1.1;
        sw.alpha *= 0.94;
        if (sw.alpha > 0.04 && sw.radius < sw.maxRadius) {
          ctx.save();
          ctx.strokeStyle = sw.color;
          ctx.globalAlpha = sw.alpha;
          ctx.lineWidth = 1.6;
          ctx.beginPath();
          ctx.arc(sw.x, sw.y, sw.radius, 0, Math.PI * 2);
          ctx.stroke();
          if (sw.label) {
            ctx.fillStyle = sw.color;
            ctx.font = '600 10px "JetBrains Mono", monospace';
            ctx.textAlign = 'center';
            ctx.fillText(sw.label, sw.x, sw.y - sw.radius - 6);
          }
          ctx.restore();
          nextWaves.push(sw);
        }
      }
      shockwavesRef.current = nextWaves;

      // Update & Draw Click Sparks
      const nextSparks: Spark[] = [];
      for (const sp of sparksRef.current) {
        sp.x += sp.vx;
        sp.y += sp.vy;
        sp.vx *= 0.93;
        sp.vy *= 0.93;
        sp.life -= 0.045;
        if (sp.life > 0) {
          ctx.save();
          ctx.globalAlpha = sp.life;
          ctx.fillStyle = sp.color;
          ctx.fillRect(sp.x - 1.5, sp.y - 1.5, 3, 3);
          ctx.restore();
          nextSparks.push(sp);
        }
      }
      sparksRef.current = nextSparks;

      // Draw Sender Node
      ctx.save();
      ctx.translate(senderX, mainY);
      ctx.rotate(frame * 0.008);
      ctx.setLineDash([5, 4]);
      ctx.strokeStyle = '#FF4F17';
      ctx.lineWidth = 1.3;
      ctx.beginPath();
      ctx.arc(0, 0, 27, 0, Math.PI * 2);
      ctx.stroke();
      ctx.restore();

      ctx.fillStyle = '#111113';
      ctx.strokeStyle = '#F4F3EE';
      ctx.lineWidth = 1.5;
      ctx.beginPath();
      ctx.arc(senderX, mainY, 20, 0, Math.PI * 2);
      ctx.fill();
      ctx.stroke();
      ctx.fillStyle = '#FF4F17';
      ctx.beginPath();
      ctx.arc(senderX, mainY, 5, 0, Math.PI * 2);
      ctx.fill();
      ctx.fillStyle = '#F4F3EE';
      ctx.font = '600 10px "JetBrains Mono", monospace';
      ctx.textAlign = 'center';
      ctx.fillText('TX // SENDER', senderX, mainY + 40);
      ctx.fillStyle = '#9E9C95';
      ctx.font = '500 9px "JetBrains Mono", monospace';
      ctx.fillText('ML-KEM-768', senderX, mainY + 53);

      // Draw Blind Mailbox Node
      ctx.save();
      ctx.translate(mailboxX, mainY);
      ctx.fillStyle = '#141417';
      ctx.strokeStyle = st.session?.mailbox_id ? '#F4F3EE' : '#3A3A44';
      ctx.lineWidth = 1.4;
      ctx.beginPath();
      for (let s = 0; s < 6; s += 1) {
        const ang = (Math.PI / 3) * s - Math.PI / 6;
        const hx = Math.cos(ang) * 23;
        const hy = Math.sin(ang) * 23;
        if (s === 0) ctx.moveTo(hx, hy);
        else ctx.lineTo(hx, hy);
      }
      ctx.closePath();
      ctx.fill();
      ctx.stroke();
      ctx.fillStyle = '#F59E0B';
      ctx.font = '700 9px "JetBrains Mono", monospace';
      ctx.textAlign = 'center';
      ctx.fillText(
        `RS(${st.session?.data_shards ?? 6},${st.session?.parity_shards ?? 4})`,
        0,
        3
      );
      ctx.restore();
      ctx.fillStyle = '#F4F3EE';
      ctx.font = '600 10px "JetBrains Mono", monospace';
      ctx.textAlign = 'center';
      ctx.fillText(labels.sim.mailboxTag, mailboxX, mainY + 40);
      ctx.fillStyle = '#9E9C95';
      ctx.font = '500 9px "JetBrains Mono", monospace';
      ctx.fillText(
        st.session?.mailbox_id ? truncateHash(st.session.mailbox_id, 6, 4) : 'EPHEMERAL',
        mailboxX,
        mainY + 53
      );

      // Draw Interactive Relay Nodes
      for (const pos of positions) {
        const { x, y, r, relay } = pos;
        const isCrashed = relay.status === 'OFFLINE_CRASHED';
        const isPurged = relay.status === 'ZEROIZED_PURGED';
        const isHovered = hoveredRelayIdxRef.current === relay.index;

        if (isHovered) {
          ctx.strokeStyle = '#F4F3EE';
          ctx.lineWidth = 1;
          ctx.beginPath();
          ctx.arc(x, y, r + 5, 0, Math.PI * 2);
          ctx.stroke();
        }

        ctx.fillStyle = isCrashed ? '#1B0D0F' : isPurged ? '#14110F' : '#131614';
        ctx.strokeStyle = isCrashed ? '#EF4444' : isPurged ? '#FF4F17' : '#4ADE80';
        ctx.lineWidth = isHovered ? 2 : 1.4;
        ctx.beginPath();
        ctx.arc(x, y, r, 0, Math.PI * 2);
        ctx.fill();
        ctx.stroke();

        if (isCrashed) {
          ctx.strokeStyle = '#EF4444';
          ctx.lineWidth = 1.6;
          ctx.beginPath();
          ctx.moveTo(x - 5, y - 5);
          ctx.lineTo(x + 5, y + 5);
          ctx.moveTo(x + 5, y - 5);
          ctx.lineTo(x - 5, y + 5);
          ctx.stroke();
        } else if (isPurged) {
          ctx.fillStyle = '#FF4F17';
          ctx.font = '700 8px "JetBrains Mono", monospace';
          ctx.textAlign = 'center';
          ctx.fillText('00', x, y + 3);
        } else {
          ctx.fillStyle = '#4ADE80';
          ctx.beginPath();
          ctx.arc(x, y, 3.2, 0, Math.PI * 2);
          ctx.fill();
        }

        ctx.fillStyle = isCrashed ? '#EF4444' : '#9E9C95';
        ctx.font = '600 9px "JetBrains Mono", monospace';
        ctx.textAlign = 'left';
        ctx.fillText(relay.label ?? `R-${String(relay.index + 1).padStart(2, '0')}`, x + r + 5, y + 3);
      }

      // Draw Receiver Node
      const isRecvVerified = st.session?.completed && !st.session?.error;
      ctx.save();
      ctx.translate(receiverX, mainY);
      ctx.rotate(-frame * 0.008);
      ctx.setLineDash([5, 4]);
      ctx.strokeStyle = st.settlement?.status === 'DisputedSlashed' ? '#EF4444' : '#4ADE80';
      ctx.lineWidth = 1.3;
      ctx.beginPath();
      ctx.arc(0, 0, 27, 0, Math.PI * 2);
      ctx.stroke();
      ctx.restore();

      ctx.fillStyle = '#111113';
      ctx.strokeStyle = isRecvVerified ? '#4ADE80' : '#F4F3EE';
      ctx.lineWidth = 1.5;
      ctx.beginPath();
      ctx.arc(receiverX, mainY, 20, 0, Math.PI * 2);
      ctx.fill();
      ctx.stroke();
      ctx.fillStyle = st.settlement?.status === 'DisputedSlashed' ? '#EF4444' : '#4ADE80';
      ctx.beginPath();
      ctx.arc(receiverX, mainY, 5, 0, Math.PI * 2);
      ctx.fill();
      ctx.fillStyle = '#F4F3EE';
      ctx.font = '600 10px "JetBrains Mono", monospace';
      ctx.textAlign = 'center';
      ctx.fillText('RX // RECEIVER', receiverX, mainY + 40);
      ctx.fillStyle = '#9E9C95';
      ctx.font = '500 9px "JetBrains Mono", monospace';
      ctx.fillText('BLAKE3 + Sig_R', receiverX, mainY + 53);

      // Draw Bottom BFT Ledger Control-Plane Rail
      const railW = Math.min(340, width * 0.56);
      const railH = 38;
      const railX = ledgerX - railW / 2;
      const railY = ledgerY - railH / 2;
      ctx.fillStyle = '#111113';
      ctx.strokeStyle =
        st.settlement?.status === 'DisputedSlashed'
          ? '#EF4444'
          : st.settlement?.status === 'Finalized'
            ? '#4ADE80'
            : '#2C2C33';
      ctx.lineWidth = 1.3;
      ctx.fillRect(railX, railY, railW, railH);
      ctx.strokeRect(railX, railY, railW, railH);

      ctx.fillStyle = '#F4F3EE';
      ctx.font = '600 10px "JetBrains Mono", monospace';
      ctx.textAlign = 'center';
      const ledgerStateText = st.settlement
        ? `${st.settlement.status.toUpperCase()}  //  BLK #${st.settlement.block_height}`
        : `${labels.sim.ledgerTag}  //  BLK #${st.ledger_height ?? 0}`;
      ctx.fillText(ledgerStateText, ledgerX, ledgerY - 2);
      ctx.fillStyle = '#9E9C95';
      ctx.font = '500 9px "JetBrains Mono", monospace';
      ctx.fillText(
        st.settlement?.c_transfer
          ? `C_transfer: ${truncateHash(st.settlement.c_transfer, 8, 6)} • 0B PLAINTEXT`
          : '3/4 ED25519 QUORUM • ZERO PLAINTEXT ON-CHAIN',
        ledgerX,
        ledgerY + 12
      );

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
      if (dx * dx + dy * dy <= (pos.r + 7) * (pos.r + 7)) {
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
    const burstColor = willCrash ? '#EF4444' : '#4ADE80';
    for (let i = 0; i < 14; i += 1) {
      const ang = (Math.PI * 2 * i) / 14 + Math.random() * 0.3;
      const spd = 1.4 + Math.random() * 2.5;
      sparksRef.current.push({
        x: hit.x,
        y: hit.y,
        vx: Math.cos(ang) * spd,
        vy: Math.sin(ang) * spd,
        life: 1,
        color: burstColor,
      });
    }
    void onToggleRelay(hit.relay);
  };

  return (
    <section className="instrument-panel overflow-hidden">
      {/* Top Instrument Calibration Bar */}
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#26262B] bg-[#141416] px-4 py-2.5">
        <div className="flex items-center gap-3">
          <span className="inline-block h-2 w-2 bg-[#FF4F17]" />
          <span className="instrument-label text-[#F4F3EE]">{t.sim.stageTag}</span>
          <span className="hidden font-mono text-[11px] text-[#62615B] md:inline">
            // {t.sim.clickRelayHint}
          </span>
        </div>

        <div className="flex items-center gap-4 font-mono text-[11px]">
          <span className="text-[#9E9C95]">
            SWARM:{' '}
            <strong className="text-[#4ADE80]">
              {onlineRelayCount}/{systemState.relays.length || 10}
            </strong>
          </span>
          <span className="text-[#9E9C95]">
            CHUNKS: <strong className="text-[#F4F3EE]">{systemState.chunks.length}</strong>
          </span>
          <span className="text-[#9E9C95]">
            {t.sim.fpsLabel}: <strong className="text-[#FF4F17]">LIVE</strong>
          </span>
        </div>
      </div>

      {/* Interactive 60 FPS Canvas Viewport */}
      <div ref={containerRef} className="relative w-full select-none bg-[#0B0B0C]">
        <canvas
          ref={canvasRef}
          onMouseMove={handleCanvasMove}
          onMouseLeave={() => {
            hoveredRelayIdxRef.current = null;
            setHoveredRelay(null);
          }}
          onClick={handleCanvasClick}
          className={`block w-full ${hoveredRelay ? 'cursor-pointer' : 'cursor-crosshair'}`}
        />

        {hoveredRelay && (
          <div
            className="pointer-events-none absolute z-20 -translate-x-1/2 -translate-y-full border border-[#34343C] bg-[#111113]/95 px-2.5 py-1.5 font-mono text-[10px] text-[#F4F3EE] shadow-xl"
            style={{ left: hoveredRelay.x, top: Math.max(42, hoveredRelay.y - 16) }}
          >
            <div className="font-bold">
              {hoveredRelay.relay.label ?? `R-${hoveredRelay.relay.index + 1}`} // SHARD #
              {hoveredRelay.relay.shard_index ?? hoveredRelay.relay.index}
            </div>
            <div className="text-[#9E9C95]">
              {formatBytes(hoveredRelay.relay.stored_bytes)} •{' '}
              <span
                className={
                  hoveredRelay.relay.status === 'ONLINE_STORING'
                    ? 'text-[#EF4444]'
                    : 'text-[#4ADE80]'
                }
              >
                {hoveredRelay.relay.status === 'ONLINE_STORING'
                  ? t.sim.hoverClickToCrash
                  : t.sim.hoverClickToRestore}
              </span>
            </div>
          </div>
        )}
      </div>

      {/* Real-Backend 1-Click Scenario Simulator Strip */}
      <div className="grid grid-cols-2 gap-px border-t border-[#26262B] bg-[#26262B] lg:grid-cols-4">
        <button
          type="button"
          disabled={isBusy}
          onClick={() => void onQuickScenario('transit')}
          className="flex items-center justify-center gap-2 bg-[#111113] px-3 py-3 font-mono text-xs font-semibold text-[#F4F3EE] transition hover:bg-[#1A1A1E] hover:text-[#FF4F17] disabled:cursor-not-allowed disabled:opacity-45"
        >
          {isBusy && activeScenario === 'transit' ? (
            <Loader2 className="h-3.5 w-3.5 animate-spin text-[#FF4F17]" />
          ) : (
            <Play className="h-3.5 w-3.5 text-[#FF4F17]" />
          )}
          <span>{isBusy && activeScenario === 'transit' ? t.sim.runningLabel : t.sim.btnLiveTransit}</span>
        </button>

        <button
          type="button"
          disabled={isBusy}
          onClick={() => void onQuickScenario('crash4')}
          className="flex items-center justify-center gap-2 bg-[#111113] px-3 py-3 font-mono text-xs font-semibold text-[#F4F3EE] transition hover:bg-[#1A1A1E] hover:text-[#F59E0B] disabled:cursor-not-allowed disabled:opacity-45"
        >
          {isBusy && activeScenario === 'crash4' ? (
            <Loader2 className="h-3.5 w-3.5 animate-spin text-[#F59E0B]" />
          ) : (
            <Zap className="h-3.5 w-3.5 text-[#F59E0B]" />
          )}
          <span>{isBusy && activeScenario === 'crash4' ? t.sim.runningLabel : t.sim.btnCrashSim}</span>
        </button>

        <button
          type="button"
          disabled={isBusy}
          onClick={() => void onSimulateFraud()}
          className="flex items-center justify-center gap-2 bg-[#111113] px-3 py-3 font-mono text-xs font-semibold text-[#F4F3EE] transition hover:bg-[#1A1A1E] hover:text-[#EF4444] disabled:cursor-not-allowed disabled:opacity-45"
        >
          {isBusy && activeScenario === 'fraud' ? (
            <Loader2 className="h-3.5 w-3.5 animate-spin text-[#EF4444]" />
          ) : (
            <Gavel className="h-3.5 w-3.5 text-[#EF4444]" />
          )}
          <span>{isBusy && activeScenario === 'fraud' ? t.sim.runningLabel : t.sim.btnFraudSlash}</span>
        </button>

        <button
          type="button"
          disabled={isBusy}
          onClick={() => void onPurgeRelays()}
          className="flex items-center justify-center gap-2 bg-[#111113] px-3 py-3 font-mono text-xs font-semibold text-[#F4F3EE] transition hover:bg-[#1A1A1E] hover:text-[#4ADE80] disabled:cursor-not-allowed disabled:opacity-45"
        >
          {isBusy && activeScenario === 'purge' ? (
            <Loader2 className="h-3.5 w-3.5 animate-spin text-[#4ADE80]" />
          ) : (
            <Flame className="h-3.5 w-3.5 text-[#4ADE80]" />
          )}
          <span>{isBusy && activeScenario === 'purge' ? t.sim.runningLabel : t.sim.btnZeroizeWave}</span>
        </button>
      </div>

      {/* Live Flight-Recorder Cryptographic Event Tape */}
      <div className="border-t border-[#26262B] bg-[#09090A] px-4 py-2.5">
        <div className="mb-1.5 flex items-center justify-between">
          <span className="font-mono text-[10px] font-semibold uppercase tracking-[0.14em] text-[#62615B]">
            {t.sim.recorderTitle}
          </span>
          <span className="font-mono text-[10px] text-[#62615B]">
            {systemState.pq_suite ?? 'Ed25519 + X25519 + ML-KEM-768'}
          </span>
        </div>
        <div className="space-y-1 max-h-20 overflow-y-auto font-mono text-[11px]">
          {events.slice(0, 4).map((ev) => {
            const color =
              ev.level === 'ok'
                ? 'text-[#4ADE80]'
                : ev.level === 'slash'
                  ? 'text-[#EF4444]'
                  : ev.level === 'warn'
                    ? 'text-[#F59E0B]'
                    : ev.level === 'purge'
                      ? 'text-[#FF4F17]'
                      : 'text-[#9E9C95]';
            return (
              <div key={ev.id} className="flex items-baseline gap-2.5 truncate">
                <span className="shrink-0 text-[#62615B]">[{ev.ts}]</span>
                <span className={`truncate ${color}`}>{ev.message}</span>
              </div>
            );
          })}
        </div>
      </div>
    </section>
  );
};
