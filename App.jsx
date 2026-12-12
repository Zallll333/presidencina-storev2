import React, { useState, useEffect, useMemo, useRef, useCallback } from 'react';
import {
  ShieldCheck,
  Sparkles,
  Flame,
  Crown,
  Users,
  CheckCircle2,
  XCircle,
  Clock,
  CreditCard,
  Upload,
  MessageCircle,
  Send,
  Star,
  Trophy,
  Search,
  User,
  LogOut,
  LogIn,
  Settings,
  Sliders,
  Package,
  BarChart3,
  Palette,
  Menu,
  X,
  ExternalLink,
  Copy,
  Check,
  AlertTriangle,
  Plus,
  Minus,
  Edit3,
  Save,
  Trash2,
  Eye,
  EyeOff,
  Lock,
  RefreshCw,
  ChevronRight,
  Zap,
  Award,
  FileText,
  History,
  Database,
  KeyRound,
  Mail,
} from 'lucide-react';

// ============================================================================
// SERVER-SIDE OWNER ACCESS CONTROL & SUPABASE CONFIGURATION
// ============================================================================

const OWNER_EMAIL_ALLOWLIST = Object.freeze(['rizalsabersembilandua@gmail.com']);
const OWNER_VERIFICATION_SECRET = 'Sabher88';

const isOwnerEmail = (email) => {
  if (!email || typeof email !== 'string') return false;
  return OWNER_EMAIL_ALLOWLIST.includes(email.trim().toLowerCase());
};

const getEnvVar = (key) => {
  if (typeof window !== 'undefined' && window.__ENV__ && window.__ENV__[key]) {
    return window.__ENV__[key];
  }
  if (typeof process !== 'undefined' && process.env && process.env[key]) {
    return process.env[key];
  }
  return '';
};

const supabaseUrl = getEnvVar('VITE_SUPABASE_URL') || getEnvVar('NEXT_PUBLIC_SUPABASE_URL');
const supabaseAnonKey =
  getEnvVar('VITE_SUPABASE_ANON_KEY') || getEnvVar('NEXT_PUBLIC_SUPABASE_ANON_KEY');

const supabaseConfig = {
  url: supabaseUrl,
  anonKey: supabaseAnonKey,
  isConfigured: Boolean(supabaseUrl && supabaseAnonKey),
};

// ============================================================================
// COMPLETE SUPABASE POSTGRESQL + GOOGLE OAUTH + RLS SCHEMA
// ============================================================================

const SUPABASE_SCHEMA_SQL = `-- PRESIDENCINA STORE - PRODUCTION POSTGRESQL & RLS SCHEMA (SUPABASE)
-- Run this SQL inside Supabase SQL Editor to connect persistent database & Google OAuth

create extension if not exists "pgcrypto";

-- 1. OWNER ALLOWLIST TABLE (BACKEND-CONTROLLED ROLE ASSIGNMENT)
create table if not exists public.owner_allowlist (
  email text primary key,
  added_at timestamptz not null default now()
);

insert into public.owner_allowlist (email)
values ('rizalsabersembilandua@gmail.com')
on conflict (email) do nothing;

alter table public.owner_allowlist enable row level security;

-- 2. USER PROFILES / CUSTOMERS
create table if not exists public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  email text unique not null,
  full_name text,
  avatar_url text,
  role text not null default 'PELANGGAN' check (role in ('PELANGGAN', 'OWNER')),
  whatsapp_number text,
  roblox_username text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

-- Automatic Role Detection Trigger on Google OAuth Sign-In
create or replace function public.handle_google_auth_user()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
declare
  assigned_role text;
begin
  if exists (
    select 1 from public.owner_allowlist
    where lower(email) = lower(new.email)
  ) then
    assigned_role := 'OWNER';
  else
    assigned_role := 'PELANGGAN';
  end if;

  insert into public.profiles (id, email, full_name, avatar_url, role)
  values (
    new.id,
    lower(new.email),
    coalesce(new.raw_user_meta_data->>'full_name', new.raw_user_meta_data->>'name', split_part(new.email, '@', 1)),
    new.raw_user_meta_data->>'avatar_url',
    assigned_role
  )
  on conflict (id) do update set
    email = excluded.email,
    full_name = coalesce(excluded.full_name, public.profiles.full_name),
    avatar_url = coalesce(excluded.avatar_url, public.profiles.avatar_url),
    role = assigned_role,
    updated_at = now();

  return new;
end;
$$;

drop trigger if exists on_auth_user_created on auth.users;
create trigger on_auth_user_created
  after insert on auth.users
  for each row execute function public.handle_google_auth_user();

-- Prevent browser-side privilege escalation on profiles.role
create or replace function public.prevent_role_tampering()
returns trigger
language plpgsql
as $$
begin
  if new.role is distinct from old.role then
    raise exception 'Security Violation: User role cannot be modified directly.';
  end if;
  return new;
end;
$$;

drop trigger if exists protect_profile_role on public.profiles;
create trigger protect_profile_role
  before update on public.profiles
  for each row execute function public.prevent_role_tampering();

-- Helper function to verify Owner in RLS policies
create or replace function public.is_owner()
returns boolean
language sql
security definer
stable
as $$
  select exists (
    select 1 from public.profiles
    where id = auth.uid()
      and role = 'OWNER'
      and lower(email) in (select lower(email) from public.owner_allowlist)
  );
$$;

-- 3. PRODUCTS & SERVICE SETTINGS (VISEND & PAYOUT)
create table if not exists public.products (
  id text primary key,
  name text not null,
  description text,
  rate_per_robux numeric(12,2) not null default 0 check (rate_per_robux >= 0),
  min_purchase integer not null default 100 check (min_purchase >= 1),
  max_purchase integer not null default 50000 check (max_purchase >= min_purchase),
  stock integer not null default 0 check (stock >= 0),
  active boolean not null default true,
  updated_at timestamptz not null default now()
);

-- 4. JAPLUS PACKAGES & INDEPENDENT SLOTS
create table if not exists public.japlus_packages (
  id text primary key,
  duration_months integer unique not null check (duration_months in (1, 3, 6, 12)),
  name text not null,
  price numeric(12,2) not null default 0 check (price >= 0),
  total_slots integer not null default 0 check (total_slots >= 0),
  filled_slots integer not null default 0 check (filled_slots >= 0 and filled_slots <= total_slots),
  active boolean not null default true,
  updated_at timestamptz not null default now()
);

-- 5. PAYMENT METHODS (PAYMENT CORNER)
create table if not exists public.payment_methods (
  id text primary key,
  name text not null,
  type text not null,
  account_number text not null,
  account_holder text not null,
  qris_image_url text,
  active boolean not null default true
);

-- 6. ORDERS & INVOICES (RATE & PRICE SNAPSHOTS)
create table if not exists public.orders (
  id uuid primary key default gen_random_uuid(),
  invoice_number text unique not null,
  tracking_token text unique not null,
  customer_id uuid not null references public.profiles(id),
  roblox_username text not null,
  roblox_password text,
  roblox_backup_code text,
  whatsapp_number text not null,
  service_type text not null check (service_type in ('visend', 'payout', 'japlus')),
  service_name text not null,
  robux_amount integer default 0,
  rate_snapshot numeric(12,2) default 0,
  package_id text references public.japlus_packages(id),
  japlus_duration integer,
  package_price_snapshot numeric(12,2) default 0,
  total_amount numeric(12,2) not null,
  community_checklist_confirmed boolean default false,
  community_eligible_verified boolean default false,
  payment_method_id text references public.payment_methods(id),
  payment_proof_url text,
  status text not null default 'Menunggu Pembayaran',
  stock_allocated boolean not null default false,
  rejection_reason text,
  admin_note text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

-- 7. CUSTOMER VOUCHES (MODERATED REVIEWS)
create table if not exists public.vouches (
  id uuid primary key default gen_random_uuid(),
  order_id uuid unique not null references public.orders(id),
  customer_id uuid not null references public.profiles(id),
  display_name text not null,
  rating integer not null check (rating between 1 and 5),
  speed_rating integer not null check (speed_rating between 1 and 5),
  friendliness_rating integer not null check (friendliness_rating between 1 and 5),
  quality_rating integer not null check (quality_rating between 1 and 5),
  comment text not null,
  approved boolean not null default false,
  hidden boolean not null default false,
  created_at timestamptz not null default now()
);

-- 8. WEBSITE & THEME SETTINGS + ADMIN LOGS
create table if not exists public.website_settings (
  id integer primary key default 1 check (id = 1),
  settings jsonb not null default '{}'::jsonb,
  theme_settings jsonb not null default '{}'::jsonb,
  updated_at timestamptz not null default now()
);

create table if not exists public.admin_activity_logs (
  id uuid primary key default gen_random_uuid(),
  actor_email text not null,
  action text not null,
  detail text not null,
  created_at timestamptz not null default now()
);

-- ENABLE ROW LEVEL SECURITY ON ALL TABLES
alter table public.profiles enable row level security;
alter table public.products enable row level security;
alter table public.japlus_packages enable row level security;
alter table public.payment_methods enable row level security;
alter table public.orders enable row level security;
alter table public.vouches enable row level security;
alter table public.website_settings enable row level security;
alter table public.admin_activity_logs enable row level security;

-- RLS POLICIES
create policy "Users view own profile or Owner views all" on public.profiles
  for select using (auth.uid() = id or public.is_owner());

create policy "Public read products" on public.products for select using (true);
create policy "Owner manage products" on public.products for all using (public.is_owner());

create policy "Public read japlus" on public.japlus_packages for select using (true);
create policy "Owner manage japlus" on public.japlus_packages for all using (public.is_owner());

create policy "Public read active payment methods" on public.payment_methods for select using (true);
create policy "Owner manage payment methods" on public.payment_methods for all using (public.is_owner());

create policy "Customers view own orders" on public.orders
  for select using (auth.uid() = customer_id or public.is_owner());
create policy "Customers create own orders" on public.orders
  for insert with check (auth.uid() = customer_id);
create policy "Customers upload payment proof on own pending order" on public.orders
  for update using (auth.uid() = customer_id and status in ('Menunggu Pembayaran', 'Menunggu Verifikasi'));
create policy "Owner full order control" on public.orders
  for all using (public.is_owner());

create policy "Public read approved vouches" on public.vouches
  for select using ((approved = true and hidden = false) or public.is_owner());
create policy "Customers insert vouch for own completed order" on public.vouches
  for insert with check (auth.uid() = customer_id);
create policy "Owner moderate vouches" on public.vouches
  for all using (public.is_owner());

create policy "Public read settings" on public.website_settings for select using (true);
create policy "Owner update settings" on public.website_settings for all using (public.is_owner());

create policy "Owner only logs" on public.admin_activity_logs for all using (public.is_owner());
`;

// ============================================================================
// CONSTANTS & COMMUNITY LINKS
// ============================================================================

const DEFAULT_WHATSAPP = '087836007499';
const DEFAULT_WHATSAPP_WA = '6287836007499';
const DEFAULT_DISCORD_URL = 'https://discord.gg/PS9sBGygY';

const ROBLOX_COMMUNITIES = [
  {
    id: 'comm-1',
    name: 'Presidencina Official Community I',
    url: 'https://www.roblox.com/share/g/89774357',
    groupId: '89774357',
  },
  {
    id: 'comm-2',
    name: 'Presidencina Official Community II',
    url: 'https://www.roblox.com/share/g/912068191',
    groupId: '912068191',
  },
];

// ============================================================================
// PRESET THEMES (CRIMSON GOTHIC DEFAULT + 6 OWNER-SELECTABLE THEMES)
// ============================================================================

const PRESET_THEMES = {
  crimson_gothic: {
    id: 'crimson_gothic',
    name: 'Crimson Gothic',
    primary: '#DC143C',
    secondary: '#6B0018',
    background: '#080507',
    surface: '#13090E',
    button: '#DC143C',
    buttonText: '#FFFFFF',
    text: '#F8F4F5',
    accent: '#FF2A55',
    glow: 'rgba(220, 20, 60, 0.45)',
    meteorPrimary: '#FF1E42',
    meteorSecondary: '#FFFFFF',
  },
  pink_luxury: {
    id: 'pink_luxury',
    name: 'Pink Luxury',
    primary: '#EC4899',
    secondary: '#831843',
    background: '#0D060A',
    surface: '#1A0B14',
    button: '#EC4899',
    buttonText: '#FFFFFF',
    text: '#FDF2F8',
    accent: '#F472B6',
    glow: 'rgba(236, 72, 153, 0.45)',
    meteorPrimary: '#F472B6',
    meteorSecondary: '#FFFFFF',
  },
  purple_galaxy: {
    id: 'purple_galaxy',
    name: 'Purple Galaxy',
    primary: '#8B5CF6',
    secondary: '#4C1D95',
    background: '#070510',
    surface: '#110C24',
    button: '#8B5CF6',
    buttonText: '#FFFFFF',
    text: '#F5F3FF',
    accent: '#A78BFA',
    glow: 'rgba(139, 92, 246, 0.45)',
    meteorPrimary: '#A78BFA',
    meteorSecondary: '#E0E7FF',
  },
  midnight_blue: {
    id: 'midnight_blue',
    name: 'Midnight Blue',
    primary: '#2563EB',
    secondary: '#1E3A8A',
    background: '#040812',
    surface: '#0B1326',
    button: '#2563EB',
    buttonText: '#FFFFFF',
    text: '#EFF6FF',
    accent: '#38BDF8',
    glow: 'rgba(37, 99, 235, 0.45)',
    meteorPrimary: '#38BDF8',
    meteorSecondary: '#FFFFFF',
  },
  rose_gold: {
    id: 'rose_gold',
    name: 'Rose Gold',
    primary: '#E11D48',
    secondary: '#881337',
    background: '#0D0808',
    surface: '#1B1112',
    button: '#D97706',
    buttonText: '#FFFFFF',
    text: '#FFFBEB',
    accent: '#FBBF24',
    glow: 'rgba(245, 158, 11, 0.4)',
    meteorPrimary: '#FBBF24',
    meteorSecondary: '#FDA4AF',
  },
  emerald_dark: {
    id: 'emerald_dark',
    name: 'Emerald Dark',
    primary: '#10B981',
    secondary: '#064E3B',
    background: '#040B08',
    surface: '#0A1913',
    button: '#10B981',
    buttonText: '#FFFFFF',
    text: '#ECFDF5',
    accent: '#34D399',
    glow: 'rgba(16, 185, 129, 0.45)',
    meteorPrimary: '#34D399',
    meteorSecondary: '#FFFFFF',
  },
  custom: {
    id: 'custom',
    name: 'Custom Color',
    primary: '#DC143C',
    secondary: '#5C0015',
    background: '#080507',
    surface: '#13090E',
    button: '#DC143C',
    buttonText: '#FFFFFF',
    text: '#FFFFFF',
    accent: '#FF2A55',
    glow: 'rgba(220, 20, 60, 0.45)',
    meteorPrimary: '#FF2A55',
    meteorSecondary: '#FFFFFF',
  },
};

// ============================================================================
// INITIAL DATABASE STATE (ZERO FAKE PRODUCTION DATA — OWNER CONFIGURED)
// ============================================================================

const INITIAL_STORE_STATE = {
  siteSettings: {
    storeName: 'PRESIDENCINA STORE',
    tagline: 'Premium Roblox Top-Up & JaPlus Official Sanctuary',
    bannerTitle: 'PRESIDENCINA STORE',
    bannerSubtitle:
      'Top-Up Robux Visend, Robux Payout, dan Layanan JaPlus Resmi dengan Sistem Transaksi Terverifikasi & Kendali Real-Time.',
    logoUrl: '',
    bannerUrl: '',
    whatsappNumber: DEFAULT_WHATSAPP,
    whatsappWa: DEFAULT_WHATSAPP_WA,
    discordUrl: DEFAULT_DISCORD_URL,
    operatingHours: '08:00 - 23:59 WIB (Setiap Hari)',
    contactEmail: 'support@presidencinastore.id',
    footerNotice:
      'PRESIDENCINA STORE adalah penyedia layanan top-up Roblox & JaPlus profesional yang aman, transparan, dan diawasi langsung oleh Owner.',
  },
  themeSettings: {
    activeThemeId: 'crimson_gothic',
    customTheme: { ...PRESET_THEMES.custom },
  },
  services: {
    visend: {
      id: 'visend',
      name: 'Robux Visend',
      description:
        'Pengiriman Robux metode Visend dengan perhitungan rate transparan dan antrean prioritas terverifikasi.',
      ratePerRobux: 0,
      minPurchase: 100,
      maxPurchase: 50000,
      stock: 0,
      active: true,
      autoDeliveryReady: false,
      deliveryEstimate: 'Diproses setelah pembayaran diverifikasi Admin (5–30 menit).',
    },
    payout: {
      id: 'payout',
      name: 'Robux Payout',
      description:
        'Pengiriman Robux melalui distribusi Group Payout resmi. Wajib bergabung komunitas minimal 14 hari.',
      ratePerRobux: 0,
      minPurchase: 100,
      maxPurchase: 50000,
      stock: 0,
      active: true,
      deliveryEstimate: 'Memerlukan verifikasi keanggotaan komunitas ≥ 14 hari oleh Admin.',
    },
  },
  japlusPackages: [
    {
      id: 'japlus-1m',
      durationMonths: 1,
      name: 'JAPLUS 1 BULAN',
      durationLabel: '1 Bulan',
      price: 0,
      totalSlots: 0,
      filledSlots: 0,
      active: true,
      description: 'Layanan JaPlus durasi 1 Bulan penuh dengan slot eksklusif terkelola.',
    },
    {
      id: 'japlus-3m',
      durationMonths: 3,
      name: 'JAPLUS 3 BULAN',
      durationLabel: '3 Bulan',
      price: 0,
      totalSlots: 0,
      filledSlots: 0,
      active: true,
      description: 'Layanan JaPlus durasi 3 Bulan penuh dengan alokasi slot prioritas.',
    },
    {
      id: 'japlus-6m',
      durationMonths: 6,
      name: 'JAPLUS 6 BULAN',
      durationLabel: '6 Bulan',
      price: 0,
      totalSlots: 0,
      filledSlots: 0,
      active: true,
      description: 'Layanan JaPlus durasi 6 Bulan penuh untuk kenyamanan jangka menengah.',
    },
    {
      id: 'japlus-12m',
      durationMonths: 12,
      name: 'JAPLUS 12 BULAN',
      durationLabel: '12 Bulan',
      price: 0,
      totalSlots: 0,
      filledSlots: 0,
      active: true,
      description: 'Layanan JaPlus durasi 12 Bulan (1 Tahun) paket VIP terlengkap.',
    },
  ],
  paymentMethods: [
    {
      id: 'pm-seabank',
      name: 'SeaBank',
      type: 'bank',
      accountNumber: '901776778150',
      accountHolder: 'PRESIDENCINA STORE',
      instructions: 'Transfer sesuai nominal invoice ke rekening SeaBank di atas lalu unggah bukti transfer.',
      active: true,
    },
    {
      id: 'pm-dana',
      name: 'DANA',
      type: 'ewallet',
      accountNumber: '085943132822',
      accountHolder: 'PRESIDENCINA STORE',
      instructions: 'Kirim saldo DANA sesuai nominal tepat lalu unggah tangkapan layar bukti transaksi.',
      active: true,
    },
    {
      id: 'pm-gopay',
      name: 'GoPay',
      type: 'ewallet',
      accountNumber: '081939785843',
      accountHolder: 'PRESIDENCINA STORE',
      instructions: 'Transfer melalui GoPay sesuai total pembayaran dan lampirkan bukti transfer.',
      active: true,
    },
    {
      id: 'pm-mandiri',
      name: 'Mandiri',
      type: 'bank',
      accountNumber: '1400026883554',
      accountHolder: 'PRESIDENCINA STORE',
      instructions: 'Transfer Bank Mandiri ke nomor rekening resmi di atas dan unggah struk pembayaran.',
      active: true,
    },
    {
      id: 'pm-jago',
      name: 'Bank Jago',
      type: 'bank',
      accountNumber: '104904393217',
      accountHolder: 'PRESIDENCINA STORE',
      instructions: 'Transfer ke rekening Bank Jago sesuai total tagihan dan unggah bukti transfer.',
      active: true,
    },
    {
      id: 'pm-qris',
      name: 'QRIS',
      type: 'qris',
      accountNumber: 'QRIS RESMI PRESIDENCINA STORE',
      accountHolder: 'PRESIDENCINA STORE',
      qrisImageUrl: '',
      instructions: 'Scan gambar QRIS asli yang diunggah Owner di bawah ini, bayar sesuai nominal, lalu unggah bukti.',
      active: true,
    },
  ],
  orders: [],
  vouches: [],
  chatMessages: [],
  stockLogs: [],
  adminLogs: [],
  registeredCustomers: [],
};

// ============================================================================
// UTILITY FUNCTIONS
// ============================================================================

const formatRupiah = (amount) => {
  const num = Number(amount) || 0;
  return new Intl.NumberFormat('id-ID', {
    style: 'currency',
    currency: 'IDR',
    maximumFractionDigits: 0,
  }).format(num);
};

const formatNumber = (num) => {
  return new Intl.NumberFormat('id-ID').format(Number(num) || 0);
};

const generateInvoiceNumber = () => {
  const now = new Date();
  const y = now.getFullYear().toString().slice(-2);
  const m = String(now.getMonth() + 1).padStart(2, '0');
  const d = String(now.getDate()).padStart(2, '0');
  const rand = Math.random().toString(36).substring(2, 7).toUpperCase();
  return `PRC-${y}${m}${d}-${rand}`;
};

const generateTrackingToken = () => {
  return (
    Math.random().toString(36).substring(2, 10).toUpperCase() +
    Math.random().toString(36).substring(2, 6).toUpperCase()
  );
};

// ============================================================================
// CONTINUOUS DIAGONAL METEOR SHOWER CANVAS COMPONENT
// ============================================================================

function MeteorShowerBackground({ meteorPrimary = '#FF1E42', meteorSecondary = '#FFFFFF' }) {
  const canvasRef = useRef(null);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    const prefersReducedMotion =
      typeof window !== 'undefined' &&
      window.matchMedia &&
      window.matchMedia('(prefers-reduced-motion: reduce)').matches;

    let animationFrameId;
    let width = (canvas.width = window.innerWidth);
    let height = (canvas.height = window.innerHeight);

    const handleResize = () => {
      if (!canvas) return;
      width = canvas.width = window.innerWidth;
      height = canvas.height = window.innerHeight;
    };

    window.addEventListener('resize', handleResize);

    const isMobile = width < 768;
    const starCount = isMobile ? 45 : 95;
    const meteorCount = prefersReducedMotion ? 0 : isMobile ? 7 : 15;

    const stars = Array.from({ length: starCount }, () => ({
      x: Math.random() * width,
      y: Math.random() * height,
      radius: Math.random() * 1.5 + 0.4,
      alpha: Math.random() * 0.7 + 0.2,
      twinkleSpeed: Math.random() * 0.02 + 0.005,
      isPrimary: Math.random() > 0.65,
    }));

    const createMeteor = (initial = false) => {
      const isCrimson = Math.random() > 0.32;
      return {
        x: initial ? Math.random() * (width + 400) - 200 : Math.random() * (width + 500) - 100,
        y: initial ? Math.random() * height : -Math.random() * 350 - 50,
        length: Math.random() * 110 + 70,
        speed: Math.random() * 4.5 + 3.2,
        thickness: Math.random() * 1.8 + 0.9,
        opacity: Math.random() * 0.65 + 0.35,
        color: isCrimson ? meteorPrimary : meteorSecondary,
      };
    };

    const meteors = Array.from({ length: meteorCount }, () => createMeteor(true));

    const render = () => {
      ctx.clearRect(0, 0, width, height);

      for (let i = 0; i < stars.length; i++) {
        const s = stars[i];
        s.alpha += s.twinkleSpeed;
        if (s.alpha > 0.95 || s.alpha < 0.15) {
          s.twinkleSpeed *= -1;
        }
        ctx.beginPath();
        ctx.arc(s.x, s.y, s.radius, 0, Math.PI * 2);
        ctx.fillStyle = s.isPrimary ? meteorPrimary : meteorSecondary;
        ctx.globalAlpha = Math.max(0.1, Math.min(0.95, s.alpha));
        ctx.fill();
      }

      for (let i = 0; i < meteors.length; i++) {
        const m = meteors[i];
        const angle = (38 * Math.PI) / 180;
        const dx = -Math.cos(angle) * m.speed;
        const dy = Math.sin(angle) * m.speed;

        const tailX = m.x + Math.cos(angle) * m.length;
        const tailY = m.y - Math.sin(angle) * m.length;

        const grad = ctx.createLinearGradient(m.x, m.y, tailX, tailY);
        grad.addColorStop(0, m.color);
        grad.addColorStop(0.35, m.color);
        grad.addColorStop(1, 'rgba(0,0,0,0)');

        ctx.save();
        ctx.globalAlpha = m.opacity;
        ctx.strokeStyle = grad;
        ctx.lineWidth = m.thickness;
        ctx.lineCap = 'round';
        ctx.beginPath();
        ctx.moveTo(m.x, m.y);
        ctx.lineTo(tailX, tailY);
        ctx.stroke();

        ctx.beginPath();
        ctx.arc(m.x, m.y, m.thickness * 1.35, 0, Math.PI * 2);
        ctx.fillStyle = '#FFFFFF';
        ctx.shadowColor = m.color;
        ctx.shadowBlur = 10;
        ctx.fill();
        ctx.restore();

        m.x += dx;
        m.y += dy;

        if (m.x < -200 || m.y > height + 200) {
          Object.assign(m, createMeteor(false));
        }
      }

      ctx.globalAlpha = 1;
      animationFrameId = requestAnimationFrame(render);
    };

    render();

    return () => {
      cancelAnimationFrame(animationFrameId);
      window.removeEventListener('resize', handleResize);
    };
  }, [meteorPrimary, meteorSecondary]);

  return (
    <canvas
      ref={canvasRef}
      aria-hidden="true"
      className="fixed inset-0 pointer-events-none z-0 w-full h-full"
    />
  );
}

// ============================================================================
// GOTHIC ORNAMENT SVG
// ============================================================================

function GothicBatOrnament({ color = '#DC143C', className = 'w-8 h-8' }) {
  return (
    <svg
      viewBox="0 0 64 32"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      className={className}
    >
      <path
        d="M32 10C30 6 27 6 26 9C21 4 11 4 2 11C7 12 10 15 11 19C15 17 19 18 22 22C25 19 29 20 32 25C35 20 39 19 42 22C45 18 49 17 53 19C54 15 57 12 62 11C53 4 43 4 38 9C37 6 34 6 32 10Z"
        fill={color}
      />
    </svg>
  );
}

// ============================================================================
// OFFICIAL DISCORD LOGO SVG
// ============================================================================

function DiscordLogo({ className = 'w-5 h-5' }) {
  return (
    <svg
      viewBox="0 0 127.14 96.36"
      fill="currentColor"
      xmlns="http://www.w3.org/2000/svg"
      className={className}
    >
      <path d="M107.7,8.07A105.15,105.15,0,0,0,81.47,0a72.06,72.06,0,0,0-3.36,6.83A97.68,97.68,0,0,0,49,6.83,72.37,72.37,0,0,0,45.64,0,105.89,105.89,0,0,0,19.39,8.09C2.79,32.65-1.71,56.6.54,80.21h0A105.73,105.73,0,0,0,32.71,96.36,77.7,77.7,0,0,0,39.6,85.25a68.42,68.42,0,0,1-10.85-5.18c.91-.66,1.8-1.34,2.66-2a75.57,75.57,0,0,0,64.32,0c.87.71,1.76,1.39,2.66,2a68.68,68.68,0,0,1-10.87,5.19,77,77,0,0,0,6.89,11.1A105.25,105.25,0,0,0,126.6,80.22h0C129.24,52.84,122.09,29.11,107.7,8.07ZM42.45,65.69C36.18,65.69,31,60,31,53s5-12.74,11.43-12.74S54,46,53.89,53,48.84,65.69,42.45,65.69Zm42.24,0C78.41,65.69,73.25,60,73.25,53s5-12.74,11.44-12.74S96.23,46,96.12,53,91.08,65.69,84.69,65.69Z" />
    </svg>
  );
}

// ============================================================================
// MAIN APPLICATION COMPONENT
// ============================================================================

export default function App() {
  const [store, setStore] = useState(() => {
    try {
      const saved = localStorage.getItem('presidencina_store_db_v3');
      if (saved) {
        const parsed = JSON.parse(saved);
        return {
          ...INITIAL_STORE_STATE,
          ...parsed,
          siteSettings: { ...INITIAL_STORE_STATE.siteSettings, ...(parsed.siteSettings || {}) },
          themeSettings: { ...INITIAL_STORE_STATE.themeSettings, ...(parsed.themeSettings || {}) },
          services: {
            visend: { ...INITIAL_STORE_STATE.services.visend, ...(parsed.services?.visend || {}) },
            payout: { ...INITIAL_STORE_STATE.services.payout, ...(parsed.services?.payout || {}) },
          },
        };
      }
    } catch (e) {
      console.error('Failed to load store state:', e);
    }
    return INITIAL_STORE_STATE;
  });

  useEffect(() => {
    try {
      localStorage.setItem('presidencina_store_db_v3', JSON.stringify(store));
    } catch (e) {
      console.error('Failed to persist store state:', e);
    }
  }, [store]);

  const [currentUser, setCurrentUser] = useState(() => {
    try {
      const savedUser = localStorage.getItem('presidencina_auth_user_v3');
      if (savedUser) {
        const parsedUser = JSON.parse(savedUser);
        const resolvedRole = isOwnerEmail(parsedUser.email) ? 'OWNER' : 'PELANGGAN';
        return { ...parsedUser, role: resolvedRole };
      }
      return null;
    } catch {
      return null;
    }
  });

  useEffect(() => {
    try {
      if (currentUser) {
        localStorage.setItem('presidencina_auth_user_v3', JSON.stringify(currentUser));
      } else {
        localStorage.removeItem('presidencina_auth_user_v3');
      }
    } catch (e) {
      console.error('Failed to persist auth user:', e);
    }
  }, [currentUser]);

  const [activePage, setActivePage] = useState('home');
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [selectedInvoiceId, setSelectedInvoiceId] = useState(null);
  const [toasts, setToasts] = useState([]);
  const [previewThemeOverride, setPreviewThemeOverride] = useState(null);
  const [pendingCheckoutDraft, setPendingCheckoutDraft] = useState(null);

  const addToast = useCallback((title, message, type = 'info') => {
    const id = Date.now() + Math.random();
    setToasts((prev) => [...prev.slice(-3), { id, title, message, type }]);
    setTimeout(() => {
      setToasts((prev) => prev.filter((t) => t.id !== id));
    }, 4500);
  }, []);

  const activeTheme = useMemo(() => {
    if (previewThemeOverride) return previewThemeOverride;
    const id = store.themeSettings.activeThemeId || 'crimson_gothic';
    if (id === 'custom') return store.themeSettings.customTheme || PRESET_THEMES.custom;
    return PRESET_THEMES[id] || PRESET_THEMES.crimson_gothic;
  }, [store.themeSettings, previewThemeOverride]);

  const navigateTo = useCallback(
    (page, extra = {}) => {
      if (page === 'owner-dashboard') {
        if (!currentUser) {
          addToast(
            'Autentikasi Diperlukan',
            'Silakan login dengan akun Google Anda terlebih dahulu.',
            'warning'
          );
          setActivePage('login');
          setMobileMenuOpen(false);
          return;
        }
        if (currentUser.role !== 'OWNER' || !isOwnerEmail(currentUser.email)) {
          addToast(
            'Akses Ditolak (403)',
            'Halaman Dashboard Owner dilindungi dan hanya dapat diakses oleh Owner.',
            'error'
          );
          setActivePage('home');
          setMobileMenuOpen(false);
          return;
        }
      }

      if (extra.invoiceId) setSelectedInvoiceId(extra.invoiceId);
      setActivePage(page);
      setMobileMenuOpen(false);
      if (typeof window !== 'undefined') {
        window.scrollTo({ top: 0, behavior: 'smooth' });
      }
    },
    [currentUser, addToast]
  );

  const appendAdminLog = useCallback(
    (action, detail) => {
      const logEntry = {
        id: `LOG-${Date.now()}-${Math.random().toString(36).slice(2, 6).toUpperCase()}`,
        timestamp: new Date().toISOString(),
        actor: currentUser?.email || OWNER_EMAIL_ALLOWLIST[0],
        action,
        detail,
      };
      setStore((prev) => ({
        ...prev,
        adminLogs: [logEntry, ...prev.adminLogs].slice(0, 150),
      }));
    },
    [currentUser]
  );

  const handleGoogleOAuthLogin = (googleProfile) => {
    const normalizedEmail = (googleProfile.email || '').trim().toLowerCase();
    const assignedRole = isOwnerEmail(normalizedEmail) ? 'OWNER' : 'PELANGGAN';

    const userRecord = {
      id: googleProfile.id || `USR-${Date.now().toString(36).toUpperCase()}`,
      name: googleProfile.name || normalizedEmail.split('@')[0],
      email: normalizedEmail,
      avatarUrl:
        googleProfile.avatarUrl ||
        `https://ui-avatars.com/api/?name=${encodeURIComponent(
          googleProfile.name || 'User'
        )}&background=DC143C&color=fff&bold=true`,
      role: assignedRole,
      lastLoginAt: new Date().toISOString(),
    };

    setCurrentUser(userRecord);

    setStore((prev) => {
      const exists = prev.registeredCustomers.some(
        (c) => c.email.toLowerCase() === userRecord.email.toLowerCase()
      );
      if (exists) {
        return {
          ...prev,
          registeredCustomers: prev.registeredCustomers.map((c) =>
            c.email.toLowerCase() === userRecord.email.toLowerCase()
              ? { ...c, ...userRecord }
              : c
          ),
        };
      }
      return {
        ...prev,
        registeredCustomers: [userRecord, ...prev.registeredCustomers],
      };
    });

    if (assignedRole === 'OWNER') {
      addToast(
        'Login Owner Terverifikasi',
        `Selamat datang kembali, ${userRecord.name}. Mengarahkan ke Dashboard Owner.`,
        'success'
      );
      setActivePage('owner-dashboard');
    } else {
      addToast(
        'Login Google Berhasil',
        `Selamat datang, ${userRecord.name} (${userRecord.email}).`,
        'success'
      );
      if (pendingCheckoutDraft) {
        setActivePage(pendingCheckoutDraft.returnPage || 'home');
      } else {
        setActivePage('home');
      }
    }
  };

  const handleLogout = () => {
    setCurrentUser(null);
    setPreviewThemeOverride(null);
    addToast('Logout Berhasil', 'Sesi akun Google Anda telah diakhiri.', 'info');
    setActivePage('home');
  };

  const createOrder = (orderPayload) => {
    if (!currentUser) {
      setPendingCheckoutDraft(orderPayload);
      addToast(
        'Login Google Diperlukan',
        'Silakan login menggunakan Google sebelum membuat invoice pesanan.',
        'warning'
      );
      navigateTo('login');
      return null;
    }

    if (orderPayload.serviceType === 'visend') {
      const svc = store.services.visend;
      if (!svc.active) {
        addToast('Layanan Nonaktif', 'Robux Visend sedang dinonaktifkan sementara.', 'error');
        return null;
      }
      if (svc.ratePerRobux <= 0) {
        addToast(
          'Rate Belum Diatur',
          'Owner belum mengatur rate Robux Visend. Silakan hubungi Admin.',
          'warning'
        );
        return null;
      }
      if (svc.stock <= 0 || orderPayload.robuxAmount > svc.stock) {
        addToast('Stok Habis / Tidak Mencukupi', 'Stok Robux Visend tidak mencukupi.', 'error');
        return null;
      }
    }

    if (orderPayload.serviceType === 'payout') {
      const svc = store.services.payout;
      if (!svc.active) {
        addToast('Layanan Nonaktif', 'Robux Payout sedang dinonaktifkan sementara.', 'error');
        return null;
      }
      if (svc.ratePerRobux <= 0) {
        addToast(
          'Rate Belum Diatur',
          'Owner belum mengatur rate Robux Payout. Silakan hubungi Admin.',
          'warning'
        );
        return null;
      }
      if (svc.stock <= 0 || orderPayload.robuxAmount > svc.stock) {
        addToast('Stok Habis / Tidak Mencukupi', 'Stok Robux Payout tidak mencukupi.', 'error');
        return null;
      }
    }

    if (orderPayload.serviceType === 'japlus') {
      const pkg = store.japlusPackages.find((p) => p.id === orderPayload.packageId);
      if (!pkg || !pkg.active) {
        addToast('Paket Tidak Tersedia', 'Paket JaPlus ini sedang nonaktif.', 'error');
        return null;
      }
      const availableSlots = Math.max(0, pkg.totalSlots - pkg.filledSlots);
      if (pkg.price <= 0) {
        addToast(
          'Harga Belum Diatur',
          'Owner belum menetapkan harga untuk paket JaPlus ini.',
          'warning'
        );
        return null;
      }
      if (availableSlots <= 0) {
        addToast('Slot Penuh', `Slot untuk ${pkg.name} saat ini sudah penuh.`, 'error');
        return null;
      }
    }

    const invoiceNumber = generateInvoiceNumber();
    const trackingToken = generateTrackingToken();

    const newOrder = {
      id: invoiceNumber,
      invoiceNumber,
      trackingToken,
      customerId: currentUser.id,
      customerName: currentUser.name,
      customerEmail: currentUser.email,
      robloxUsername: orderPayload.robloxUsername.trim(),
      robloxPassword: orderPayload.robloxPassword || '',
      robloxBackupCode: orderPayload.robloxBackupCode || '',
      whatsappNumber: orderPayload.whatsappNumber.trim(),
      serviceType: orderPayload.serviceType,
      serviceName: orderPayload.serviceName,
      robuxAmount: orderPayload.robuxAmount || 0,
      rateSnapshot: orderPayload.rateSnapshot || 0,
      packageId: orderPayload.packageId || null,
      japlusDuration: orderPayload.japlusDuration || null,
      packagePriceSnapshot: orderPayload.packagePriceSnapshot || 0,
      totalAmount: orderPayload.totalAmount,
      communityChecklistConfirmed: Boolean(orderPayload.communityChecklistConfirmed),
      communityEligibleVerified: false,
      paymentMethodId: orderPayload.paymentMethodId || '',
      paymentMethodName: orderPayload.paymentMethodName || 'Belum Dipilih',
      paymentProofDataUrl: '',
      paymentProofFileName: '',
      paymentSubmittedAt: null,
      paymentVerifiedAt: null,
      status: 'Menunggu Pembayaran',
      stockAllocated: false,
      rejectionReason: '',
      adminNote: '',
      vouchSubmitted: false,
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
    };

    setStore((prev) => ({
      ...prev,
      orders: [newOrder, ...prev.orders],
    }));

    setPendingCheckoutDraft(null);
    setSelectedInvoiceId(newOrder.invoiceNumber);
    addToast(
      'Transaksi Berhasil Dibuat',
      `Invoice ${newOrder.invoiceNumber} siap dibayar di Payment Corner.`,
      'success'
    );
    navigateTo('invoice', { invoiceId: newOrder.invoiceNumber });
    return newOrder;
  };

  const submitPaymentProof = (invoiceNumber, paymentMethodId, proofDataUrl, proofFileName) => {
    const method = store.paymentMethods.find((m) => m.id === paymentMethodId);
    setStore((prev) => ({
      ...prev,
      orders: prev.orders.map((ord) => {
        if (ord.invoiceNumber !== invoiceNumber) return ord;
        return {
          ...ord,
          paymentMethodId,
          paymentMethodName: method ? method.name : ord.paymentMethodName,
          paymentProofDataUrl: proofDataUrl,
          paymentProofFileName: proofFileName,
          paymentSubmittedAt: new Date().toISOString(),
          status: 'Menunggu Verifikasi',
          rejectionReason: '',
          updatedAt: new Date().toISOString(),
        };
      }),
    }));
    addToast(
      'Pembayaran Menunggu Verifikasi',
      'Bukti transfer terkirim. Admin akan segera memverifikasi pembayaran Anda.',
      'info'
    );
  };

  const updateOrderStatusByOwner = (invoiceNumber, nextStatus, options = {}) => {
    setStore((prev) => {
      const targetOrder = prev.orders.find((o) => o.invoiceNumber === invoiceNumber);
      if (!targetOrder) return prev;

      let updatedServices = { ...prev.services };
      let updatedJaplus = [...prev.japlusPackages];
      let updatedStockLogs = [...prev.stockLogs];
      let nextStockAllocated = targetOrder.stockAllocated;

      const shouldAllocate =
        ['Pembayaran Berhasil', 'Sedang Diproses', 'Sukses'].includes(nextStatus) &&
        !targetOrder.stockAllocated;

      const shouldRelease =
        ['Gagal', 'Dibatalkan'].includes(nextStatus) && targetOrder.stockAllocated;

      if (shouldAllocate) {
        if (targetOrder.serviceType === 'visend') {
          const currentStock = updatedServices.visend.stock;
          if (currentStock < targetOrder.robuxAmount) {
            addToast(
              'Stok Tidak Cukup',
              `Stok Robux Visend (${formatNumber(currentStock)}) kurang dari pesanan (${formatNumber(
                targetOrder.robuxAmount
              )}).`,
              'error'
            );
            return prev;
          }
          const newStock = Math.max(0, currentStock - targetOrder.robuxAmount);
          updatedServices.visend = { ...updatedServices.visend, stock: newStock };
          nextStockAllocated = true;
          updatedStockLogs = [
            {
              id: `STK-${Date.now()}`,
              timestamp: new Date().toISOString(),
              item: 'Robux Visend',
              change: -targetOrder.robuxAmount,
              remaining: newStock,
              reason: `Alokasi Otomatis Invoice ${invoiceNumber}`,
            },
            ...updatedStockLogs,
          ];
        } else if (targetOrder.serviceType === 'payout') {
          const currentStock = updatedServices.payout.stock;
          if (currentStock < targetOrder.robuxAmount) {
            addToast(
              'Stok Tidak Cukup',
              `Stok Robux Payout (${formatNumber(currentStock)}) kurang dari pesanan (${formatNumber(
                targetOrder.robuxAmount
              )}).`,
              'error'
            );
            return prev;
          }
          const newStock = Math.max(0, currentStock - targetOrder.robuxAmount);
          updatedServices.payout = { ...updatedServices.payout, stock: newStock };
          nextStockAllocated = true;
          updatedStockLogs = [
            {
              id: `STK-${Date.now()}`,
              timestamp: new Date().toISOString(),
              item: 'Robux Payout',
              change: -targetOrder.robuxAmount,
              remaining: newStock,
              reason: `Alokasi Otomatis Invoice ${invoiceNumber}`,
            },
            ...updatedStockLogs,
          ];
        } else if (targetOrder.serviceType === 'japlus') {
          const pkgIndex = updatedJaplus.findIndex((p) => p.id === targetOrder.packageId);
          if (pkgIndex !== -1) {
            const pkg = updatedJaplus[pkgIndex];
            if (pkg.filledSlots >= pkg.totalSlots) {
              addToast('Slot Penuh', `Slot ${pkg.name} sudah mencapai batas maksimum.`, 'error');
              return prev;
            }
            const nextFilled = Math.min(pkg.totalSlots, pkg.filledSlots + 1);
            updatedJaplus[pkgIndex] = { ...pkg, filledSlots: nextFilled };
            nextStockAllocated = true;
            updatedStockLogs = [
              {
                id: `STK-${Date.now()}`,
                timestamp: new Date().toISOString(),
                item: pkg.name,
                change: -1,
                remaining: pkg.totalSlots - nextFilled,
                reason: `Alokasi Slot Invoice ${invoiceNumber}`,
              },
              ...updatedStockLogs,
            ];
          }
        }
      } else if (shouldRelease) {
        if (targetOrder.serviceType === 'visend') {
          const newStock = updatedServices.visend.stock + targetOrder.robuxAmount;
          updatedServices.visend = { ...updatedServices.visend, stock: newStock };
          nextStockAllocated = false;
          updatedStockLogs = [
            {
              id: `STK-${Date.now()}`,
              timestamp: new Date().toISOString(),
              item: 'Robux Visend',
              change: +targetOrder.robuxAmount,
              remaining: newStock,
              reason: `Pengembalian Stok (${nextStatus}) Invoice ${invoiceNumber}`,
            },
            ...updatedStockLogs,
          ];
        } else if (targetOrder.serviceType === 'payout') {
          const newStock = updatedServices.payout.stock + targetOrder.robuxAmount;
          updatedServices.payout = { ...updatedServices.payout, stock: newStock };
          nextStockAllocated = false;
          updatedStockLogs = [
            {
              id: `STK-${Date.now()}`,
              timestamp: new Date().toISOString(),
              item: 'Robux Payout',
              change: +targetOrder.robuxAmount,
              remaining: newStock,
              reason: `Pengembalian Stok (${nextStatus}) Invoice ${invoiceNumber}`,
            },
            ...updatedStockLogs,
          ];
        } else if (targetOrder.serviceType === 'japlus') {
          const pkgIndex = updatedJaplus.findIndex((p) => p.id === targetOrder.packageId);
          if (pkgIndex !== -1) {
            const pkg = updatedJaplus[pkgIndex];
            const nextFilled = Math.max(0, pkg.filledSlots - 1);
            updatedJaplus[pkgIndex] = { ...pkg, filledSlots: nextFilled };
            nextStockAllocated = false;
            updatedStockLogs = [
              {
                id: `STK-${Date.now()}`,
                timestamp: new Date().toISOString(),
                item: pkg.name,
                change: +1,
                remaining: pkg.totalSlots - nextFilled,
                reason: `Pengembalian Slot (${nextStatus}) Invoice ${invoiceNumber}`,
              },
              ...updatedStockLogs,
            ];
          }
        }
      }

      const updatedOrders = prev.orders.map((ord) => {
        if (ord.invoiceNumber !== invoiceNumber) return ord;
        return {
          ...ord,
          status: nextStatus,
          stockAllocated: nextStockAllocated,
          paymentVerifiedAt:
            nextStatus === 'Pembayaran Berhasil' && !ord.paymentVerifiedAt
              ? new Date().toISOString()
              : ord.paymentVerifiedAt,
          rejectionReason:
            options.rejectionReason !== undefined ? options.rejectionReason : ord.rejectionReason,
          adminNote: options.adminNote !== undefined ? options.adminNote : ord.adminNote,
          communityEligibleVerified:
            options.communityEligibleVerified !== undefined
              ? options.communityEligibleVerified
              : ord.communityEligibleVerified,
          updatedAt: new Date().toISOString(),
        };
      });

      return {
        ...prev,
        services: updatedServices,
        japlusPackages: updatedJaplus,
        stockLogs: updatedStockLogs,
        orders: updatedOrders,
      };
    });

    appendAdminLog('Update Status Pesanan', `Invoice ${invoiceNumber} diubah ke "${nextStatus}"`);
    addToast(
      `Status: ${nextStatus}`,
      `Pesanan ${invoiceNumber} berhasil diperbarui ke ${nextStatus}.`,
      nextStatus === 'Gagal' || nextStatus === 'Dibatalkan' ? 'error' : 'success'
    );
  };

  const submitCustomerVouch = (vouchPayload) => {
    if (!currentUser) return;
    const order = store.orders.find(
      (o) =>
        o.invoiceNumber === vouchPayload.invoiceNumber &&
        o.customerId === currentUser.id &&
        o.status === 'Sukses' &&
        !o.vouchSubmitted
    );

    if (!order) {
      addToast(
        'Tidak Memenuhi Syarat',
        'Vouch hanya dapat diberikan sekali untuk transaksi berstatus Sukses.',
        'error'
      );
      return;
    }

    const newVouch = {
      id: `VCH-${Date.now()}`,
      invoiceNumber: order.invoiceNumber,
      customerId: currentUser.id,
      displayName: vouchPayload.useAlias
        ? vouchPayload.aliasName.trim() || 'Pelanggan Terverifikasi'
        : order.robloxUsername || currentUser.name,
      serviceName: order.serviceName,
      rating: Number(vouchPayload.rating),
      speedRating: Number(vouchPayload.speedRating),
      friendlinessRating: Number(vouchPayload.friendlinessRating),
      qualityRating: Number(vouchPayload.qualityRating),
      comment: vouchPayload.comment.trim(),
      approved: false,
      hidden: false,
      createdAt: new Date().toISOString(),
    };

    setStore((prev) => ({
      ...prev,
      vouches: [newVouch, ...prev.vouches],
      orders: prev.orders.map((o) =>
        o.invoiceNumber === order.invoiceNumber ? { ...o, vouchSubmitted: true } : o
      ),
    }));

    addToast(
      'Customer Vouch Terkirim',
      'Terima kasih! Penilaian Anda telah masuk moderasi Owner.',
      'success'
    );
  };

  const sendChatMessage = (text, senderRole = 'customer') => {
    if (!text.trim()) return;
    const msg = {
      id: `MSG-${Date.now()}-${Math.random().toString(36).slice(2, 5)}`,
      senderRole,
      senderName:
        senderRole === 'owner'
          ? 'Owner PRESIDENCINA STORE'
          : currentUser?.name || 'Pengunjung',
      senderEmail: currentUser?.email || 'guest',
      text: text.trim(),
      createdAt: new Date().toISOString(),
    };
    setStore((prev) => ({
      ...prev,
      chatMessages: [...prev.chatMessages, msg],
    }));
  };

  const approvedVouches = useMemo(
    () => store.vouches.filter((v) => v.approved && !v.hidden),
    [store.vouches]
  );

  const averageVouchRating = useMemo(() => {
    if (approvedVouches.length === 0) return 0;
    const sum = approvedVouches.reduce((acc, v) => acc + v.rating, 0);
    return (sum / approvedVouches.length).toFixed(1);
  }, [approvedVouches]);

  const ownerSummaryMetrics = useMemo(() => {
    const totalTransactions = store.orders.length;
    const successfulOrders = store.orders.filter((o) => o.status === 'Sukses');
    const totalRevenue = successfulOrders.reduce((acc, o) => acc + (Number(o.totalAmount) || 0), 0);
    const waitingPayment = store.orders.filter((o) => o.status === 'Menunggu Pembayaran').length;
    const waitingVerification = store.orders.filter(
      (o) => o.status === 'Menunggu Verifikasi'
    ).length;
    const processingOrders = store.orders.filter(
      (o) => o.status === 'Sedang Diproses' || o.status === 'Pembayaran Berhasil'
    ).length;
    const successCount = successfulOrders.length;

    const totalJaPlusSlots = store.japlusPackages.reduce(
      (acc, p) => acc + (Number(p.totalSlots) || 0),
      0
    );
    const filledJaPlusSlots = store.japlusPackages.reduce(
      (acc, p) => acc + (Number(p.filledSlots) || 0),
      0
    );
    const availableJaPlusSlots = Math.max(0, totalJaPlusSlots - filledJaPlusSlots);

    return {
      totalTransactions,
      totalRevenue,
      totalCustomers: store.registeredCustomers.length,
      waitingPayment,
      waitingVerification,
      processingOrders,
      successCount,
      visendStock: store.services.visend.stock,
      payoutStock: store.services.payout.stock,
      totalJaPlusSlots,
      filledJaPlusSlots,
      availableJaPlusSlots,
    };
  }, [store]);

  const currentInvoice = useMemo(
    () => store.orders.find((o) => o.invoiceNumber === selectedInvoiceId) || null,
    [store.orders, selectedInvoiceId]
  );

  return (
    <div
      className="min-h-screen relative overflow-x-hidden selection:bg-red-600 selection:text-white transition-colors duration-300"
      style={{
        backgroundColor: activeTheme.background,
        color: activeTheme.text,
      }}
    >
      <MeteorShowerBackground
        meteorPrimary={activeTheme.meteorPrimary}
        meteorSecondary={activeTheme.meteorSecondary}
      />

      <div
        aria-hidden="true"
        className="fixed -top-40 -left-40 w-96 h-96 rounded-full blur-3xl pointer-events-none opacity-25 z-0"
        style={{ backgroundColor: activeTheme.primary }}
      />
      <div
        aria-hidden="true"
        className="fixed top-1/3 -right-40 w-[30rem] h-[30rem] rounded-full blur-3xl pointer-events-none opacity-20 z-0"
        style={{ backgroundColor: activeTheme.secondary }}
      />

      <div className="fixed bottom-4 right-4 z-50 flex flex-col gap-2.5 max-w-sm w-[calc(100vw-2rem)] pointer-events-none">
        {toasts.map((t) => (
          <div
            key={t.id}
            className="pointer-events-auto rounded-2xl p-4 border backdrop-blur-xl shadow-2xl flex items-start gap-3 transition-all"
            style={{
              backgroundColor: activeTheme.surface,
              borderColor:
                t.type === 'error'
                  ? '#EF4444'
                  : t.type === 'success'
                  ? '#10B981'
                  : activeTheme.primary,
              boxShadow: `0 10px 30px ${activeTheme.glow}`,
            }}
          >
            <div className="mt-0.5">
              {t.type === 'error' ? (
                <AlertTriangle className="w-5 h-5 text-red-400" />
              ) : t.type === 'success' ? (
                <CheckCircle2 className="w-5 h-5 text-emerald-400" />
              ) : (
                <Sparkles className="w-5 h-5" style={{ color: activeTheme.accent }} />
              )}
            </div>
            <div className="flex-1 min-w-0">
              <p className="text-sm font-bold tracking-wide">{t.title}</p>
              <p className="text-xs opacity-80 mt-0.5 leading-relaxed">{t.message}</p>
            </div>
          </div>
        ))}
      </div>

      {previewThemeOverride && (
        <div
          className="sticky top-0 z-50 px-4 py-2 text-xs font-bold flex flex-wrap items-center justify-center gap-3 border-b"
          style={{
            backgroundColor: activeTheme.primary,
            color: activeTheme.buttonText,
            borderColor: 'rgba(255,255,255,0.2)',
          }}
        >
          <span className="flex items-center gap-1.5">
            <Eye className="w-4 h-4" /> MODE LIVE PREVIEW TEMA: {previewThemeOverride.name}
          </span>
          <button
            onClick={() => setPreviewThemeOverride(null)}
            className="px-2.5 py-0.5 rounded bg-black/40 hover:bg-black/60 text-white"
          >
            Tutup Preview
          </button>
        </div>
      )}

      <header
        className="sticky top-0 z-40 border-b backdrop-blur-xl"
        style={{
          backgroundColor: `${activeTheme.background}D9`,
          borderColor: `${activeTheme.primary}40`,
        }}
      >
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 h-20 flex items-center justify-between gap-3">
          <button
            onClick={() => navigateTo('home')}
            className="flex items-center gap-3 text-left group focus:outline-none"
          >
            <div
              className="w-11 h-11 rounded-2xl flex items-center justify-center border relative overflow-hidden transition-transform group-hover:scale-105"
              style={{
                backgroundColor: activeTheme.surface,
                borderColor: activeTheme.primary,
                boxShadow: `0 0 20px ${activeTheme.glow}`,
              }}
            >
              {store.siteSettings.logoUrl ? (
                <img
                  src={store.siteSettings.logoUrl}
                  alt={store.siteSettings.storeName}
                  className="w-full h-full object-cover"
                />
              ) : (
                <GothicBatOrnament color={activeTheme.accent} className="w-8 h-8" />
              )}
            </div>
            <div>
              <div className="flex items-center gap-2">
                <span className="font-black tracking-wider text-base sm:text-lg uppercase">
                  {store.siteSettings.storeName}
                </span>
              </div>
              <p className="text-[11px] opacity-70 hidden sm:block">
                {store.siteSettings.tagline}
              </p>
            </div>
          </button>

          <nav className="hidden xl:flex items-center gap-1">
            {[
              { id: 'home', label: 'Beranda' },
              { id: 'services', label: 'Layanan' },
              { id: 'robux-visend', label: 'Visend' },
              { id: 'robux-payout', label: 'Payout' },
              { id: 'japlus', label: 'JaPlus' },
              { id: 'payment-corner', label: 'Payment Corner' },
              { id: 'vouch', label: 'Customer Vouch' },
              { id: 'leaderboard', label: 'Leaderboard' },
              { id: 'track-order', label: 'Lacak Pesanan' },
              { id: 'live-chat', label: 'Live Chat' },
            ].map((item) => {
              const active = activePage === item.id;
              return (
                <button
                  key={item.id}
                  onClick={() => navigateTo(item.id)}
                  className="px-3 py-2 rounded-xl text-xs font-semibold transition-all"
                  style={{
                    backgroundColor: active ? `${activeTheme.primary}30` : 'transparent',
                    color: active ? activeTheme.accent : activeTheme.text,
                    border: active ? `1px solid ${activeTheme.primary}66` : '1px solid transparent',
                  }}
                >
                  {item.label}
                </button>
              );
            })}
          </nav>

          <div className="flex items-center gap-2">
            <a
              href={store.siteSettings.discordUrl || DEFAULT_DISCORD_URL}
              target="_blank"
              rel="noreferrer"
              title="Join Discord PRESIDENCINA STORE"
              className="hidden sm:inline-flex items-center gap-1.5 px-3 py-2 rounded-xl text-xs font-extrabold text-white bg-[#5865F2] hover:bg-[#4752C4] border border-white/15 shadow-md transition"
            >
              <DiscordLogo className="w-4 h-4" />
              <span className="hidden md:inline">Discord</span>
            </a>

            {currentUser?.role === 'OWNER' && (
              <button
                onClick={() => navigateTo('owner-dashboard')}
                className="px-3 py-2 rounded-xl text-xs font-extrabold flex items-center gap-1.5 border transition hover:scale-105"
                style={{
                  backgroundColor: `${activeTheme.primary}25`,
                  borderColor: activeTheme.primary,
                  color: activeTheme.accent,
                  boxShadow: `0 0 16px ${activeTheme.glow}`,
                }}
              >
                <Crown className="w-4 h-4" />
                <span className="hidden sm:inline">Owner Panel</span>
              </button>
            )}

            {currentUser ? (
              <div className="flex items-center gap-2">
                <button
                  onClick={() => navigateTo('profile')}
                  className="flex items-center gap-2 px-2.5 py-1.5 rounded-xl border border-white/15 hover:border-white/30 transition"
                  style={{ backgroundColor: activeTheme.surface }}
                >
                  <img
                    src={currentUser.avatarUrl}
                    alt={currentUser.name}
                    className="w-7 h-7 rounded-full object-cover border border-white/20"
                  />
                  <div className="hidden md:block text-left">
                    <p className="text-xs font-bold leading-none">{currentUser.name}</p>
                    <p className="text-[10px] opacity-65 mt-0.5">
                      {currentUser.role === 'OWNER' ? 'OWNER' : 'PELANGGAN'}
                    </p>
                  </div>
                </button>
                <button
                  onClick={handleLogout}
                  title="Logout"
                  className="p-2.5 rounded-xl border border-white/10 hover:bg-red-500/20 hover:border-red-500/50 transition"
                >
                  <LogOut className="w-4 h-4 text-red-400" />
                </button>
              </div>
            ) : (
              <button
                onClick={() => navigateTo('login')}
                className="px-4 py-2.5 rounded-xl text-xs font-extrabold flex items-center gap-2 transition hover:brightness-110"
                style={{
                  backgroundColor: activeTheme.button,
                  color: activeTheme.buttonText,
                  boxShadow: `0 4px 18px ${activeTheme.glow}`,
                }}
              >
                <LogIn className="w-4 h-4" />
                <span>LOGIN GOOGLE</span>
              </button>
            )}

            <button
              onClick={() => setMobileMenuOpen((prev) => !prev)}
              aria-label="Toggle Menu"
              className="xl:hidden p-2.5 rounded-xl border border-white/15 hover:bg-white/10 transition"
            >
              {mobileMenuOpen ? <X className="w-5 h-5" /> : <Menu className="w-5 h-5" />}
            </button>
          </div>
        </div>

        {mobileMenuOpen && (
          <div
            className="xl:hidden border-t px-4 py-4 space-y-2 backdrop-blur-2xl"
            style={{
              backgroundColor: activeTheme.surface,
              borderColor: `${activeTheme.primary}40`,
            }}
          >
            <div className="grid grid-cols-2 sm:grid-cols-3 gap-2">
              {[
                { id: 'home', label: 'Beranda' },
                { id: 'services', label: 'Daftar Layanan' },
                { id: 'robux-visend', label: 'Robux Visend' },
                { id: 'robux-payout', label: 'Robux Payout' },
                { id: 'japlus', label: 'Paket JaPlus' },
                { id: 'payment-corner', label: 'Payment Corner' },
                { id: 'vouch', label: 'Customer Vouch' },
                { id: 'leaderboard', label: 'Top Leaderboard' },
                { id: 'track-order', label: 'Lacak Pesanan' },
                { id: 'live-chat', label: 'Live Chat' },
                ...(currentUser ? [{ id: 'profile', label: 'Profil & Riwayat Transaksi' }] : []),
                ...(currentUser?.role === 'OWNER'
                  ? [{ id: 'owner-dashboard', label: 'Dashboard Owner' }]
                  : []),
              ].map((item) => (
                <button
                  key={item.id}
                  onClick={() => navigateTo(item.id)}
                  className="px-3 py-2.5 rounded-xl text-left text-xs font-bold border transition"
                  style={{
                    backgroundColor:
                      activePage === item.id ? `${activeTheme.primary}25` : 'rgba(255,255,255,0.03)',
                    borderColor:
                      activePage === item.id ? activeTheme.primary : 'rgba(255,255,255,0.08)',
                    color: activePage === item.id ? activeTheme.accent : activeTheme.text,
                  }}
                >
                  {item.label}
                </button>
              ))}
              <a
                href={store.siteSettings.discordUrl || DEFAULT_DISCORD_URL}
                target="_blank"
                rel="noreferrer"
                className="px-3 py-2.5 rounded-xl text-left text-xs font-extrabold text-white bg-[#5865F2] hover:bg-[#4752C4] border border-white/15 flex items-center gap-2 transition"
              >
                <DiscordLogo className="w-4 h-4 shrink-0" />
                <span>Join Discord</span>
              </a>
            </div>
          </div>
        )}
      </header>

      <main className="relative z-10 max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-8 sm:py-10 space-y-12">
        {activePage === 'home' && (
          <div className="space-y-14">
            <section
              className="relative rounded-3xl p-6 sm:p-10 lg:p-14 border overflow-hidden"
              style={{
                backgroundColor: activeTheme.surface,
                borderColor: `${activeTheme.primary}66`,
                boxShadow: `0 25px 60px -15px ${activeTheme.glow}`,
              }}
            >
              {store.siteSettings.bannerUrl && (
                <img
                  src={store.siteSettings.bannerUrl}
                  alt="Banner"
                  className="absolute inset-0 w-full h-full object-cover opacity-20 pointer-events-none"
                />
              )}
              <div className="relative z-10 max-w-3xl space-y-6">
                <div
                  className="inline-flex items-center gap-2 px-3.5 py-1.5 rounded-full text-xs font-bold border"
                  style={{
                    backgroundColor: `${activeTheme.primary}25`,
                    borderColor: `${activeTheme.primary}70`,
                    color: activeTheme.accent,
                  }}
                >
                  <Flame className="w-3.5 h-3.5" />
                  <span>OFFICIAL CRIMSON SANCTUARY • {store.siteSettings.operatingHours}</span>
                </div>

                <h1 className="text-3xl sm:text-5xl lg:text-6xl font-black tracking-tight leading-[1.08] uppercase">
                  {store.siteSettings.bannerTitle}
                </h1>

                <p className="text-sm sm:text-base lg:text-lg opacity-85 leading-relaxed max-w-2xl">
                  {store.siteSettings.bannerSubtitle}
                </p>

                <div className="flex flex-wrap items-center gap-3 pt-2">
                  <button
                    onClick={() => navigateTo('robux-visend')}
                    className="px-6 py-4 rounded-2xl font-extrabold text-sm flex items-center gap-2.5 transition transform hover:-translate-y-0.5"
                    style={{
                      backgroundColor: activeTheme.button,
                      color: activeTheme.buttonText,
                      boxShadow: `0 10px 30px ${activeTheme.glow}`,
                    }}
                  >
                    <Zap className="w-5 h-5" />
                    <span>BELI ROBUX VISEND</span>
                  </button>
                  <button
                    onClick={() => navigateTo('robux-payout')}
                    className="px-6 py-4 rounded-2xl font-extrabold text-sm border border-white/20 bg-white/5 hover:bg-white/10 flex items-center gap-2 transition"
                  >
                    <Users className="w-5 h-5" style={{ color: activeTheme.accent }} />
                    <span>ROBUX PAYOUT</span>
                  </button>
                  <button
                    onClick={() => navigateTo('japlus')}
                    className="px-6 py-4 rounded-2xl font-extrabold text-sm border border-white/20 bg-white/5 hover:bg-white/10 flex items-center gap-2 transition"
                  >
                    <Crown className="w-5 h-5" style={{ color: activeTheme.accent }} />
                    <span>PAKET JAPLUS</span>
                  </button>
                  <a
                    href={store.siteSettings.discordUrl || DEFAULT_DISCORD_URL}
                    target="_blank"
                    rel="noreferrer"
                    className="px-6 py-4 rounded-2xl font-extrabold text-sm text-white bg-[#5865F2] hover:bg-[#4752C4] border border-white/20 flex items-center gap-2.5 shadow-lg transition"
                  >
                    <DiscordLogo className="w-5 h-5" />
                    <span>JOIN DISCORD</span>
                  </a>
                </div>
              </div>
            </section>

            <section className="space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <h2 className="text-xl sm:text-2xl font-black tracking-wide uppercase flex items-center gap-2">
                    <GothicBatOrnament color={activeTheme.accent} className="w-6 h-6" />
                    <span>STATUS STOK & RATE REAL-TIME</span>
                  </h2>
                  <p className="text-xs opacity-70 mt-1">
                    Seluruh harga, rate, dan ketersediaan stok dikelola langsung oleh Owner.
                  </p>
                </div>
                <button
                  onClick={() => navigateTo('services')}
                  className="text-xs font-bold flex items-center gap-1 hover:underline"
                  style={{ color: activeTheme.accent }}
                >
                  <span>Lihat Semua Layanan</span>
                  <ChevronRight className="w-4 h-4" />
                </button>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
                <div
                  className="rounded-3xl p-6 sm:p-7 border flex flex-col justify-between space-y-6 transition hover:border-opacity-100"
                  style={{
                    backgroundColor: activeTheme.surface,
                    borderColor: `${activeTheme.primary}55`,
                  }}
                >
                  <div className="space-y-4">
                    <div className="flex items-start justify-between gap-3">
                      <div>
                        <span className="text-[11px] font-bold uppercase tracking-widest opacity-70">
                          Layanan 01
                        </span>
                        <h3 className="text-2xl font-black uppercase mt-0.5">ROBUX VISEND</h3>
                      </div>
                      <StatusBadge
                        active={store.services.visend.active}
                        inStock={store.services.visend.stock > 0}
                        outLabel="STOK HABIS"
                        accent={activeTheme.accent}
                      />
                    </div>

                    <p className="text-xs sm:text-sm opacity-80 leading-relaxed">
                      {store.services.visend.description}
                    </p>

                    <div className="grid grid-cols-2 gap-3 pt-2">
                      <div className="p-3.5 rounded-2xl bg-black/40 border border-white/10">
                        <p className="text-[11px] opacity-65">Stok Tersedia</p>
                        <p className="text-lg sm:text-xl font-black mt-0.5">
                          {store.services.visend.stock > 0
                            ? `${formatNumber(store.services.visend.stock)} Robux`
                            : 'STOK HABIS'}
                        </p>
                      </div>
                      <div className="p-3.5 rounded-2xl bg-black/40 border border-white/10">
                        <p className="text-[11px] opacity-65">Rate per 1 Robux</p>
                        <p
                          className="text-lg sm:text-xl font-black mt-0.5"
                          style={{ color: activeTheme.accent }}
                        >
                          {store.services.visend.ratePerRobux > 0
                            ? formatRupiah(store.services.visend.ratePerRobux)
                            : 'Menunggu Owner'}
                        </p>
                      </div>
                    </div>
                  </div>

                  <button
                    onClick={() => navigateTo('robux-visend')}
                    disabled={!store.services.visend.active || store.services.visend.stock <= 0}
                    className="w-full py-3.5 rounded-2xl font-extrabold text-sm flex items-center justify-center gap-2 transition disabled:opacity-40 disabled:cursor-not-allowed"
                    style={{
                      backgroundColor: activeTheme.button,
                      color: activeTheme.buttonText,
                    }}
                  >
                    <span>
                      {store.services.visend.stock <= 0
                        ? 'STOK HABIS'
                        : 'BELI ROBUX VISEND SEKARANG'}
                    </span>
                    <ChevronRight className="w-4 h-4" />
                  </button>
                </div>

                <div
                  className="rounded-3xl p-6 sm:p-7 border flex flex-col justify-between space-y-6 transition"
                  style={{
                    backgroundColor: activeTheme.surface,
                    borderColor: `${activeTheme.primary}55`,
                  }}
                >
                  <div className="space-y-4">
                    <div className="flex items-start justify-between gap-3">
                      <div>
                        <span className="text-[11px] font-bold uppercase tracking-widest opacity-70">
                          Layanan 02 • Syarat Komunitas 14 Hari
                        </span>
                        <h3 className="text-2xl font-black uppercase mt-0.5">ROBUX PAYOUT</h3>
                      </div>
                      <StatusBadge
                        active={store.services.payout.active}
                        inStock={store.services.payout.stock > 0}
                        outLabel="STOK HABIS"
                        accent={activeTheme.accent}
                      />
                    </div>

                    <p className="text-xs sm:text-sm opacity-80 leading-relaxed">
                      {store.services.payout.description}
                    </p>

                    <div className="grid grid-cols-2 gap-3 pt-2">
                      <div className="p-3.5 rounded-2xl bg-black/40 border border-white/10">
                        <p className="text-[11px] opacity-65">Stok Tersedia</p>
                        <p className="text-lg sm:text-xl font-black mt-0.5">
                          {store.services.payout.stock > 0
                            ? `${formatNumber(store.services.payout.stock)} Robux`
                            : 'STOK HABIS'}
                        </p>
                      </div>
                      <div className="p-3.5 rounded-2xl bg-black/40 border border-white/10">
                        <p className="text-[11px] opacity-65">Rate per 1 Robux</p>
                        <p
                          className="text-lg sm:text-xl font-black mt-0.5"
                          style={{ color: activeTheme.accent }}
                        >
                          {store.services.payout.ratePerRobux > 0
                            ? formatRupiah(store.services.payout.ratePerRobux)
                            : 'Menunggu Owner'}
                        </p>
                      </div>
                    </div>
                  </div>

                  <button
                    onClick={() => navigateTo('robux-payout')}
                    disabled={!store.services.payout.active || store.services.payout.stock <= 0}
                    className="w-full py-3.5 rounded-2xl font-extrabold text-sm flex items-center justify-center gap-2 transition disabled:opacity-40 disabled:cursor-not-allowed"
                    style={{
                      backgroundColor: activeTheme.button,
                      color: activeTheme.buttonText,
                    }}
                  >
                    <span>
                      {store.services.payout.stock <= 0
                        ? 'STOK HABIS'
                        : 'BELI ROBUX PAYOUT SEKARANG'}
                    </span>
                    <ChevronRight className="w-4 h-4" />
                  </button>
                </div>
              </div>
            </section>

            <JaPlusPackagesGrid
              packages={store.japlusPackages}
              theme={activeTheme}
              onSelectPackage={() => navigateTo('japlus')}
            />

            <PaymentCornerSection
              store={store}
              theme={activeTheme}
              compact
              onOpenFull={() => navigateTo('payment-corner')}
            />

            <div className="grid grid-cols-1 lg:grid-cols-2 gap-8">
              <CustomerVouchSection
                vouches={approvedVouches}
                averageRating={averageVouchRating}
                theme={activeTheme}
                compact
                onOpenAll={() => navigateTo('vouch')}
              />
              <LeaderboardSection
                orders={store.orders}
                theme={activeTheme}
                compact
                onOpenAll={() => navigateTo('leaderboard')}
              />
            </div>
          </div>
        )}

        {activePage === 'services' && (
          <div className="space-y-10">
            <SectionHeader
              title="DAFTAR LAYANAN RESMI"
              subtitle="Pilih layanan top-up Robux atau paket JaPlus sesuai kebutuhan Anda."
              theme={activeTheme}
            />
            <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
              <div
                className="rounded-3xl p-6 border flex flex-col justify-between space-y-5"
                style={{
                  backgroundColor: activeTheme.surface,
                  borderColor: `${activeTheme.primary}55`,
                }}
              >
                <div className="space-y-3">
                  <StatusBadge
                    active={store.services.visend.active}
                    inStock={store.services.visend.stock > 0}
                    outLabel="STOK HABIS"
                    accent={activeTheme.accent}
                  />
                  <h3 className="text-2xl font-black">ROBUX VISEND</h3>
                  <p className="text-xs opacity-80 leading-relaxed">
                    {store.services.visend.description}
                  </p>
                  <div className="p-3.5 rounded-2xl bg-black/40 border border-white/10 space-y-1 text-xs">
                    <div className="flex justify-between">
                      <span className="opacity-70">Rate:</span>
                      <span className="font-bold">
                        {store.services.visend.ratePerRobux > 0
                          ? `${formatRupiah(store.services.visend.ratePerRobux)} / Robux`
                          : 'Belum diatur'}
                      </span>
                    </div>
                    <div className="flex justify-between">
                      <span className="opacity-70">Stok:</span>
                      <span className="font-bold">
                        {store.services.visend.stock > 0
                          ? `${formatNumber(store.services.visend.stock)} Robux`
                          : 'STOK HABIS'}
                      </span>
                    </div>
                  </div>
                </div>
                <button
                  onClick={() => navigateTo('robux-visend')}
                  className="w-full py-3.5 rounded-2xl font-extrabold text-xs uppercase"
                  style={{ backgroundColor: activeTheme.button, color: activeTheme.buttonText }}
                >
                  Pilih Robux Visend
                </button>
              </div>

              <div
                className="rounded-3xl p-6 border flex flex-col justify-between space-y-5"
                style={{
                  backgroundColor: activeTheme.surface,
                  borderColor: `${activeTheme.primary}55`,
                }}
              >
                <div className="space-y-3">
                  <StatusBadge
                    active={store.services.payout.active}
                    inStock={store.services.payout.stock > 0}
                    outLabel="STOK HABIS"
                    accent={activeTheme.accent}
                  />
                  <h3 className="text-2xl font-black">ROBUX PAYOUT</h3>
                  <p className="text-xs opacity-80 leading-relaxed">
                    {store.services.payout.description}
                  </p>
                  <div className="p-3.5 rounded-2xl bg-black/40 border border-white/10 space-y-1 text-xs">
                    <div className="flex justify-between">
                      <span className="opacity-70">Rate:</span>
                      <span className="font-bold">
                        {store.services.payout.ratePerRobux > 0
                          ? `${formatRupiah(store.services.payout.ratePerRobux)} / Robux`
                          : 'Belum diatur'}
                      </span>
                    </div>
                    <div className="flex justify-between">
                      <span className="opacity-70">Stok:</span>
                      <span className="font-bold">
                        {store.services.payout.stock > 0
                          ? `${formatNumber(store.services.payout.stock)} Robux`
                          : 'STOK HABIS'}
                      </span>
                    </div>
                  </div>
                </div>
                <button
                  onClick={() => navigateTo('robux-payout')}
                  className="w-full py-3.5 rounded-2xl font-extrabold text-xs uppercase"
                  style={{ backgroundColor: activeTheme.button, color: activeTheme.buttonText }}
                >
                  Pilih Robux Payout
                </button>
              </div>

              <div
                className="rounded-3xl p-6 border flex flex-col justify-between space-y-5"
                style={{
                  backgroundColor: activeTheme.surface,
                  borderColor: `${activeTheme.primary}55`,
                }}
              >
                <div className="space-y-3">
                  <StatusBadge
                    active={store.japlusPackages.some((p) => p.active)}
                    inStock={store.japlusPackages.some(
                      (p) => p.active && p.totalSlots - p.filledSlots > 0
                    )}
                    outLabel="SLOT PENUH"
                    accent={activeTheme.accent}
                  />
                  <h3 className="text-2xl font-black">JAPLUS / JASA PLUS</h3>
                  <p className="text-xs opacity-80 leading-relaxed">
                    Layanan JaPlus eksklusif dengan pilihan durasi 1 Bulan, 3 Bulan, 6 Bulan, dan 12 Bulan.
                  </p>
                  <div className="p-3.5 rounded-2xl bg-black/40 border border-white/10 space-y-1 text-xs">
                    <div className="flex justify-between">
                      <span className="opacity-70">Pilihan Durasi:</span>
                      <span className="font-bold">1, 3, 6, 12 Bulan</span>
                    </div>
                    <div className="flex justify-between">
                      <span className="opacity-70">Total Slot Tersedia:</span>
                      <span className="font-bold">
                        {ownerSummaryMetrics.availableJaPlusSlots} Slot
                      </span>
                    </div>
                  </div>
                </div>
                <button
                  onClick={() => navigateTo('japlus')}
                  className="w-full py-3.5 rounded-2xl font-extrabold text-xs uppercase"
                  style={{ backgroundColor: activeTheme.button, color: activeTheme.buttonText }}
                >
                  Pilih Paket JaPlus
                </button>
              </div>
            </div>
          </div>
        )}

        {activePage === 'robux-visend' && (
          <RobuxOrderSection
            mode="visend"
            service={store.services.visend}
            paymentMethods={store.paymentMethods.filter((m) => m.active)}
            currentUser={currentUser}
            theme={activeTheme}
            onCreateOrder={createOrder}
            onNavigateLogin={() => navigateTo('login')}
          />
        )}

        {activePage === 'robux-payout' && (
          <RobuxOrderSection
            mode="payout"
            service={store.services.payout}
            paymentMethods={store.paymentMethods.filter((m) => m.active)}
            currentUser={currentUser}
            theme={activeTheme}
            onCreateOrder={createOrder}
            onNavigateLogin={() => navigateTo('login')}
          />
        )}

        {activePage === 'japlus' && (
          <JaPlusOrderSection
            packages={store.japlusPackages}
            paymentMethods={store.paymentMethods.filter((m) => m.active)}
            currentUser={currentUser}
            theme={activeTheme}
            onCreateOrder={createOrder}
            onNavigateLogin={() => navigateTo('login')}
          />
        )}

        {activePage === 'payment-corner' && (
          <PaymentCornerSection store={store} theme={activeTheme} />
        )}

        {activePage === 'invoice' && (
          <InvoiceDetailSection
            invoice={currentInvoice}
            store={store}
            theme={activeTheme}
            onSubmitProof={submitPaymentProof}
            onBackHome={() => navigateTo('home')}
          />
        )}

        {activePage === 'track-order' && (
          <OrderTrackingSection
            orders={store.orders}
            currentUser={currentUser}
            theme={activeTheme}
            onOpenInvoice={(inv) => navigateTo('invoice', { invoiceId: inv })}
          />
        )}

        {activePage === 'vouch' && (
          <CustomerVouchSection
            vouches={approvedVouches}
            averageRating={averageVouchRating}
            theme={activeTheme}
            currentUser={currentUser}
            userOrders={
              currentUser ? store.orders.filter((o) => o.customerId === currentUser.id) : []
            }
            onSubmitVouch={submitCustomerVouch}
          />
        )}

        {activePage === 'leaderboard' && (
          <LeaderboardSection orders={store.orders} theme={activeTheme} />
        )}

        {activePage === 'live-chat' && (
          <LiveChatSection
            messages={store.chatMessages}
            currentUser={currentUser}
            siteSettings={store.siteSettings}
            theme={activeTheme}
            onSendMessage={(txt) =>
              sendChatMessage(txt, currentUser?.role === 'OWNER' ? 'owner' : 'customer')
            }
          />
        )}

        {activePage === 'profile' && (
          <CustomerProfileSection
            currentUser={currentUser}
            orders={
              currentUser ? store.orders.filter((o) => o.customerId === currentUser.id) : []
            }
            theme={activeTheme}
            onLoginRedirect={() => navigateTo('login')}
            onLogout={handleLogout}
            onOpenInvoice={(inv) => navigateTo('invoice', { invoiceId: inv })}
            onNavigateVouch={() => navigateTo('vouch')}
            onNavigateOwner={() => navigateTo('owner-dashboard')}
          />
        )}

        {activePage === 'login' && (
          <LoginAuthSection
            theme={activeTheme}
            onLoginSuccess={handleGoogleOAuthLogin}
          />
        )}

        {activePage === 'owner-dashboard' && (
          <OwnerDashboardSection
            store={store}
            setStore={setStore}
            metrics={ownerSummaryMetrics}
            theme={activeTheme}
            currentUser={currentUser}
            onUpdateOrderStatus={updateOrderStatusByOwner}
            onSendOwnerChat={(txt) => sendChatMessage(txt, 'owner')}
            onPreviewTheme={setPreviewThemeOverride}
            appendAdminLog={appendAdminLog}
            addToast={addToast}
          />
        )}
      </main>

      <div className="fixed bottom-4 left-4 z-40 flex items-center gap-2">
        <button
          onClick={() => navigateTo('live-chat')}
          className="px-4 py-3 rounded-2xl font-extrabold text-xs flex items-center gap-2 border shadow-2xl backdrop-blur-xl transition hover:scale-105"
          style={{
            backgroundColor: activeTheme.surface,
            borderColor: activeTheme.primary,
            color: activeTheme.text,
            boxShadow: `0 8px 25px ${activeTheme.glow}`,
          }}
        >
          <MessageCircle className="w-4 h-4" style={{ color: activeTheme.accent }} />
          <span>Live Chat</span>
        </button>
      </div>

      <footer
        className="relative z-10 border-t mt-20 py-10 px-4 sm:px-6 lg:px-8"
        style={{
          backgroundColor: `${activeTheme.surface}E6`,
          borderColor: `${activeTheme.primary}35`,
        }}
      >
        <div className="max-w-7xl mx-auto flex flex-col md:flex-row items-start md:items-center justify-between gap-6">
          <div className="space-y-2 max-w-xl">
            <div className="flex items-center gap-2.5">
              <GothicBatOrnament color={activeTheme.accent} className="w-6 h-6" />
              <span className="font-black tracking-wider uppercase text-base">
                {store.siteSettings.storeName}
              </span>
            </div>
            <p className="text-xs opacity-75 leading-relaxed">{store.siteSettings.footerNotice}</p>
            <p className="text-[11px] opacity-60">
              Jam Pelayanan: {store.siteSettings.operatingHours} • WhatsApp:{' '}
              {store.siteSettings.whatsappNumber}
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-3 text-xs font-bold">
            <button onClick={() => navigateTo('payment-corner')} className="hover:underline">
              Payment Corner
            </button>
            <button onClick={() => navigateTo('vouch')} className="hover:underline">
              Customer Vouch
            </button>
            <button onClick={() => navigateTo('leaderboard')} className="hover:underline">
              Leaderboard
            </button>
            <button onClick={() => navigateTo('track-order')} className="hover:underline">
              Lacak Pesanan
            </button>
            <button onClick={() => navigateTo('live-chat')} className="hover:underline">
              Live Chat
            </button>
            <a
              href={store.siteSettings.discordUrl || DEFAULT_DISCORD_URL}
              target="_blank"
              rel="noreferrer"
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-[#5865F2] hover:bg-[#4752C4] text-white font-bold transition"
            >
              <DiscordLogo className="w-4 h-4" />
              <span>Discord Server</span>
            </a>
            <a
              href={`https://wa.me/${store.siteSettings.whatsappWa}`}
              target="_blank"
              rel="noreferrer"
              className="px-3.5 py-2 rounded-xl bg-emerald-600 hover:bg-emerald-500 text-white font-bold"
            >
              WhatsApp Seller
            </a>
          </div>
        </div>
      </footer>
    </div>
  );
}

function SectionHeader({ title, subtitle, theme }) {
  return (
    <div className="space-y-1.5">
      <div className="flex items-center gap-2.5">
        <GothicBatOrnament color={theme.accent} className="w-7 h-7" />
        <h2 className="text-2xl sm:text-3xl font-black uppercase tracking-wide">{title}</h2>
      </div>
      {subtitle && <p className="text-xs sm:text-sm opacity-75 max-w-2xl">{subtitle}</p>}
    </div>
  );
}

function StatusBadge({ active, inStock, outLabel = 'STOK HABIS', accent = '#FF2A55' }) {
  if (!active) {
    return (
      <span className="px-3 py-1 rounded-full text-[11px] font-black uppercase bg-zinc-800 text-zinc-400 border border-zinc-700">
        NONAKTIF
      </span>
    );
  }
  if (!inStock) {
    return (
      <span className="px-3 py-1 rounded-full text-[11px] font-black uppercase bg-red-950/90 text-red-400 border border-red-500/40">
        {outLabel}
      </span>
    );
  }
  return (
    <span
      className="px-3 py-1 rounded-full text-[11px] font-black uppercase border"
      style={{
        backgroundColor: 'rgba(16, 185, 129, 0.14)',
        borderColor: 'rgba(16, 185, 129, 0.45)',
        color: '#34D399',
      }}
    >
      TERSEDIA
    </span>
  );
}

function OrderStatusPill({ status }) {
  const styles = {
    'Menunggu Pembayaran': 'bg-amber-500/15 text-amber-300 border-amber-500/40',
    'Menunggu Verifikasi': 'bg-sky-500/15 text-sky-300 border-sky-500/40',
    'Pembayaran Berhasil': 'bg-indigo-500/15 text-indigo-300 border-indigo-500/40',
    'Sedang Diproses': 'bg-purple-500/15 text-purple-300 border-purple-500/40',
    Sukses: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40',
    Gagal: 'bg-red-500/15 text-red-300 border-red-500/40',
    Dibatalkan: 'bg-zinc-500/15 text-zinc-300 border-zinc-500/40',
  };
  return (
    <span
      className={`px-3 py-1 rounded-full text-[11px] font-extrabold border inline-flex items-center gap-1.5 ${
        styles[status] || 'bg-white/10 text-white border-white/20'
      }`}
    >
      <span className="w-1.5 h-1.5 rounded-full bg-current" />
      {status}
    </span>
  );
}

function JaPlusPackagesGrid({ packages, theme, onSelectPackage }) {
  return (
    <section className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h2 className="text-xl sm:text-2xl font-black uppercase tracking-wide flex items-center gap-2">
            <Crown className="w-6 h-6" style={{ color: theme.accent }} />
            <span>PILIHAN PAKET JAPLUS</span>
          </h2>
          <p className="text-xs opacity-70 mt-1">
            Slot setiap durasi dikelola secara terpisah dan real-time oleh Owner.
          </p>
        </div>
      </div>

      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-5">
        {packages.map((pkg) => {
          const availableSlots = Math.max(0, (pkg.totalSlots || 0) - (pkg.filledSlots || 0));
          const isAvailable = pkg.active && availableSlots > 0 && pkg.price > 0;

          return (
            <div
              key={pkg.id}
              className="rounded-3xl p-6 border flex flex-col justify-between space-y-5 transition hover:-translate-y-1"
              style={{
                backgroundColor: theme.surface,
                borderColor: isAvailable ? `${theme.primary}66` : 'rgba(255,255,255,0.12)',
                boxShadow: isAvailable ? `0 12px 35px -12px ${theme.glow}` : 'none',
              }}
            >
              <div className="space-y-4">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-extrabold uppercase tracking-wider opacity-75">
                    Durasi {pkg.durationLabel}
                  </span>
                  <StatusBadge
                    active={pkg.active}
                    inStock={availableSlots > 0}
                    outLabel="SLOT PENUH"
                    accent={theme.accent}
                  />
                </div>

                <h3 className="text-xl font-black uppercase">{pkg.name}</h3>

                <div className="p-4 rounded-2xl bg-black/45 border border-white/10 space-y-2">
                  <div className="flex items-center justify-between text-xs">
                    <span className="opacity-70">Harga:</span>
                    <span className="text-base font-black" style={{ color: theme.accent }}>
                      {pkg.price > 0 ? formatRupiah(pkg.price) : 'Belum diatur'}
                    </span>
                  </div>
                  <div className="flex items-center justify-between text-xs">
                    <span className="opacity-70">Slot Tersedia:</span>
                    <span className="font-extrabold">
                      {availableSlots > 0 ? `${availableSlots} Slot` : 'SLOT PENUH'}
                    </span>
                  </div>
                </div>

                <p className="text-xs opacity-75 leading-relaxed">{pkg.description}</p>
              </div>

              <button
                onClick={() => onSelectPackage(pkg)}
                disabled={!pkg.active || availableSlots <= 0}
                className="w-full py-3.5 rounded-2xl font-black text-xs uppercase tracking-wider transition disabled:opacity-40 disabled:cursor-not-allowed"
                style={{
                  backgroundColor: theme.button,
                  color: theme.buttonText,
                }}
              >
                {!pkg.active ? 'PAKET NONAKTIF' : availableSlots <= 0 ? 'SLOT PENUH' : 'BELI SEKARANG'}
              </button>
            </div>
          );
        })}
      </div>
    </section>
  );
}

function RobuxOrderSection({
  mode,
  service,
  paymentMethods,
  currentUser,
  theme,
  onCreateOrder,
  onNavigateLogin,
}) {
  const isPayout = mode === 'payout';
  const [robloxUsername, setRobloxUsername] = useState('');
  const [robuxAmount, setRobuxAmount] = useState(service.minPurchase || 100);
  const [whatsappNumber, setWhatsappNumber] = useState('');
  const [selectedPaymentId, setSelectedPaymentId] = useState(paymentMethods[0]?.id || '');
  const [communityJoinedCheck, setCommunityJoinedCheck] = useState(false);
  const [formError, setFormError] = useState('');

  useEffect(() => {
    if (!selectedPaymentId && paymentMethods.length > 0) {
      setSelectedPaymentId(paymentMethods[0].id);
    }
  }, [paymentMethods, selectedPaymentId]);

  const numericRobux = Math.max(0, Number(robuxAmount) || 0);
  const totalPrice = numericRobux * (Number(service.ratePerRobux) || 0);

  const handleSubmit = (e) => {
    e.preventDefault();
    setFormError('');

    if (!currentUser) {
      onNavigateLogin();
      return;
    }
    if (!service.active) {
      setFormError('Layanan sedang dinonaktifkan oleh Owner.');
      return;
    }
    if (service.ratePerRobux <= 0) {
      setFormError('Rate Robux belum diatur oleh Owner.');
      return;
    }
    if (service.stock <= 0) {
      setFormError('STOK HABIS. Silakan tunggu restock dari Owner.');
      return;
    }
    if (!robloxUsername.trim() || robloxUsername.trim().length < 3) {
      setFormError('Masukkan Username Roblox yang valid (minimal 3 karakter).');
      return;
    }
    if (numericRobux < service.minPurchase) {
      setFormError(`Minimum pembelian adalah ${formatNumber(service.minPurchase)} Robux.`);
      return;
    }
    if (numericRobux > service.maxPurchase) {
      setFormError(`Maksimum pembelian per transaksi adalah ${formatNumber(service.maxPurchase)} Robux.`);
      return;
    }
    if (numericRobux > service.stock) {
      setFormError(`Jumlah Robux melebihi stok tersedia (${formatNumber(service.stock)} Robux).`);
      return;
    }
    if (!whatsappNumber.trim() || whatsappNumber.trim().length < 9) {
      setFormError('Masukkan nomor WhatsApp aktif Anda.');
      return;
    }
    if (isPayout && !communityJoinedCheck) {
      setFormError(
        'Anda wajib mencentang konfirmasi keanggotaan komunitas Roblox minimal 14 hari sebelum memesan Robux Payout.'
      );
      return;
    }

    const chosenMethod = paymentMethods.find((m) => m.id === selectedPaymentId);

    onCreateOrder({
      returnPage: isPayout ? 'robux-payout' : 'robux-visend',
      serviceType: mode,
      serviceName: service.name,
      robloxUsername,
      robuxAmount: numericRobux,
      rateSnapshot: service.ratePerRobux,
      totalAmount: totalPrice,
      whatsappNumber,
      communityChecklistConfirmed: isPayout ? communityJoinedCheck : false,
      paymentMethodId: chosenMethod?.id || '',
      paymentMethodName: chosenMethod?.name || 'Belum Dipilih',
    });
  };

  return (
    <div className="space-y-8">
      <SectionHeader
        title={isPayout ? 'PEMBELIAN ROBUX PAYOUT' : 'PEMBELIAN ROBUX VISEND'}
        subtitle={service.description}
        theme={theme}
      />

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-8">
        <div className="space-y-6">
          <div
            className="rounded-3xl p-6 border space-y-4"
            style={{ backgroundColor: theme.surface, borderColor: `${theme.primary}55` }}
          >
            <div className="flex items-center justify-between">
              <span className="text-xs font-extrabold uppercase opacity-75">Status Layanan</span>
              <StatusBadge
                active={service.active}
                inStock={service.stock > 0}
                outLabel="STOK HABIS"
                accent={theme.accent}
              />
            </div>

            <div className="space-y-2.5 text-xs">
              <div className="p-3.5 rounded-2xl bg-black/40 border border-white/10 flex justify-between items-center">
                <span className="opacity-70">Stok Tersedia</span>
                <span className="font-black text-sm">
                  {service.stock > 0 ? `${formatNumber(service.stock)} Robux` : 'STOK HABIS'}
                </span>
              </div>
              <div className="p-3.5 rounded-2xl bg-black/40 border border-white/10 flex justify-between items-center">
                <span className="opacity-70">Rate per 1 Robux</span>
                <span className="font-black text-sm" style={{ color: theme.accent }}>
                  {service.ratePerRobux > 0 ? formatRupiah(service.ratePerRobux) : 'Belum diatur'}
                </span>
              </div>
              <div className="p-3.5 rounded-2xl bg-black/40 border border-white/10 flex justify-between items-center">
                <span className="opacity-70">Batas Pembelian</span>
                <span className="font-bold">
                  {formatNumber(service.minPurchase)} – {formatNumber(service.maxPurchase)} R$
                </span>
              </div>
            </div>

            <div className="p-4 rounded-2xl bg-white/5 border border-white/10 text-xs space-y-1.5">
              <p className="font-bold flex items-center gap-1.5" style={{ color: theme.accent }}>
                <Clock className="w-4 h-4" />
                <span>Informasi Pengiriman</span>
              </p>
              <p className="opacity-80 leading-relaxed">
                {!isPayout && service.autoDeliveryReady
                  ? 'Sistem pengiriman otomatis aktif: Robux diproses secara instan setelah pembayaran terverifikasi.'
                  : service.deliveryEstimate}
              </p>
            </div>
          </div>

          {isPayout && (
            <div
              className="rounded-3xl p-6 border space-y-4"
              style={{ backgroundColor: theme.surface, borderColor: `${theme.primary}75` }}
            >
              <h3 className="text-sm font-black uppercase flex items-center gap-2 text-amber-300">
                <AlertTriangle className="w-4 h-4" />
                <span>Syarat Wajib Komunitas (14 Hari)</span>
              </h3>
              <p className="text-xs opacity-80 leading-relaxed">
                Pelanggan wajib sudah bergabung dengan salah satu komunitas Roblox resmi di bawah ini minimal <strong>14 hari</strong> sebelum memesan Robux Payout. Admin akan memverifikasi tanggal bergabung Anda secara manual.
              </p>
              <div className="space-y-2.5">
                {ROBLOX_COMMUNITIES.map((comm, idx) => (
                  <a
                    key={comm.id}
                    href={comm.url}
                    target="_blank"
                    rel="noreferrer"
                    className="w-full py-3 px-4 rounded-2xl border border-white/15 bg-black/50 hover:bg-white/10 text-xs font-extrabold flex items-center justify-between transition"
                  >
                    <span>
                      Komunitas Roblox #{idx + 1} (ID: {comm.groupId})
                    </span>
                    <ExternalLink className="w-4 h-4" style={{ color: theme.accent }} />
                  </a>
                ))}
              </div>
            </div>
          )}
        </div>

        <form
          onSubmit={handleSubmit}
          className="lg:col-span-2 rounded-3xl p-6 sm:p-8 border space-y-6"
          style={{ backgroundColor: theme.surface, borderColor: `${theme.primary}55` }}
        >
          <div className="flex items-center justify-between border-b border-white/10 pb-4">
            <h3 className="text-lg font-black uppercase">Form Pemesanan {service.name}</h3>
            {currentUser ? (
              <span className="text-xs text-emerald-400 font-bold flex items-center gap-1">
                <CheckCircle2 className="w-4 h-4" /> Login: {currentUser.email}
              </span>
            ) : (
              <button
                type="button"
                onClick={onNavigateLogin}
                className="text-xs font-extrabold underline"
                style={{ color: theme.accent }}
              >
                Login Google Dulu →
              </button>
            )}
          </div>

          {formError && (
            <div className="p-4 rounded-2xl bg-red-950/70 border border-red-500/50 text-xs text-red-200 font-semibold flex items-start gap-2.5">
              <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5 text-red-400" />
              <span>{formError}</span>
            </div>
          )}

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-5">
            <div>
              <label className="block text-xs font-bold uppercase tracking-wider mb-2">
                Username Roblox *
              </label>
              <input
                type="text"
                required
                value={robloxUsername}
                onChange={(e) => setRobloxUsername(e.target.value)}
                placeholder="Contoh: PresidencinaKing"
                className="w-full px-4 py-3.5 rounded-2xl bg-black/50 border border-white/15 text-sm focus:outline-none focus:border-red-500"
              />
            </div>

            <div>
              <label className="block text-xs font-bold uppercase tracking-wider mb-2">
                Nomor WhatsApp Aktif *
              </label>
              <input
                type="tel"
                required
                value={whatsappNumber}
                onChange={(e) => setWhatsappNumber(e.target.value)}
                placeholder="Contoh: 081234567890"
                className="w-full px-4 py-3.5 rounded-2xl bg-black/50 border border-white/15 text-sm focus:outline-none focus:border-red-500"
              />
            </div>
          </div>

          <div>
            <label className="block text-xs font-bold uppercase tracking-wider mb-2">
              Jumlah Robux *
            </label>
            <input
              type="number"
              required
              min={service.minPurchase}
              max={Math.min(service.maxPurchase, service.stock || service.maxPurchase)}
              value={robuxAmount}
              onChange={(e) => setRobuxAmount(e.target.value)}
              className="w-full px-4 py-3.5 rounded-2xl bg-black/50 border border-white/15 text-base font-black focus:outline-none focus:border-red-500"
            />
            <div className="flex flex-wrap gap-2 mt-2.5">
              {[100, 250, 500, 1000, 2500, 5000].map((preset) => (
                <button
                  key={preset}
                  type="button"
                  onClick={() => setRobuxAmount(preset)}
                  className="px-3 py-1.5 rounded-xl text-xs font-bold border border-white/15 bg-white/5 hover:bg-white/15 transition"
                >
                  {formatNumber(preset)} R$
                </button>
              ))}
            </div>
          </div>

          <div>
            <label className="block text-xs font-bold uppercase tracking-wider mb-2">
              Pilih Metode Pembayaran
            </label>
            <div className="grid grid-cols-2 sm:grid-cols-3 gap-2.5">
              {paymentMethods.map((pm) => (
                <button
                  key={pm.id}
                  type="button"
                  onClick={() => setSelectedPaymentId(pm.id)}
                  className="p-3 rounded-2xl border text-left transition"
                  style={{
                    backgroundColor:
                      selectedPaymentId === pm.id ? `${theme.primary}25` : 'rgba(0,0,0,0.4)',
                    borderColor:
                      selectedPaymentId === pm.id ? theme.primary : 'rgba(255,255,255,0.1)',
                  }}
                >
                  <p className="text-xs font-black">{pm.name}</p>
                  <p className="text-[10px] opacity-65 truncate mt-0.5">{pm.accountNumber}</p>
                </button>
              ))}
            </div>
          </div>

          {isPayout && (
            <label className="flex items-start gap-3 p-4 rounded-2xl bg-black/45 border border-white/15 cursor-pointer">
              <input
                type="checkbox"
                checked={communityJoinedCheck}
                onChange={(e) => setCommunityJoinedCheck(e.target.checked)}
                className="mt-1 w-4 h-4 accent-red-600"
              />
              <span className="text-xs opacity-90 leading-relaxed">
                Saya menyatakan sudah bergabung ke komunitas Roblox resmi PRESIDENCINA STORE minimal <strong>14 hari</strong> dan bersedia menunggu pengecekan kelayakan oleh Admin.
              </span>
            </label>
          )}

          <div className="p-5 rounded-2xl bg-black/60 border border-white/15 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
            <div>
              <p className="text-xs opacity-70">
                Kalkulasi Otomatis ({formatNumber(numericRobux)} Robux ×{' '}
                {formatRupiah(service.ratePerRobux)})
              </p>
              <p className="text-2xl sm:text-3xl font-black mt-1" style={{ color: theme.accent }}>
                {formatRupiah(totalPrice)}
              </p>
            </div>

            <button
              type="submit"
              disabled={!service.active || service.stock <= 0}
              className="px-7 py-4 rounded-2xl font-black text-sm uppercase tracking-wider transition disabled:opacity-40"
              style={{
                backgroundColor: theme.button,
                color: theme.buttonText,
                boxShadow: `0 10px 25px ${theme.glow}`,
              }}
            >
              {!currentUser
                ? 'LOGIN GOOGLE & CHECKOUT'
                : service.stock <= 0
                ? 'STOK HABIS'
                : 'BUAT INVOICE SEKARANG'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}

function JaPlusOrderSection({
  packages,
  paymentMethods,
  currentUser,
  theme,
  onCreateOrder,
  onNavigateLogin,
}) {
  const [selectedPkgId, setSelectedPkgId] = useState(packages[0]?.id || 'japlus-1m');
  const [robloxUsername, setRobloxUsername] = useState('');
  const [robloxPassword, setRobloxPassword] = useState('');
  const [robloxBackupCode, setRobloxBackupCode] = useState('');
  const [whatsappNumber, setWhatsappNumber] = useState('');
  const [selectedPaymentId, setSelectedPaymentId] = useState(paymentMethods[0]?.id || '');
  const [formError, setFormError] = useState('');

  const selectedPkg = packages.find((p) => p.id === selectedPkgId) || packages[0];
  const availableSlots = selectedPkg
    ? Math.max(0, (selectedPkg.totalSlots || 0) - (selectedPkg.filledSlots || 0))
    : 0;

  const handleSubmit = (e) => {
    e.preventDefault();
    setFormError('');

    if (!currentUser) {
      onNavigateLogin();
      return;
    }
    if (!selectedPkg || !selectedPkg.active) {
      setFormError('Paket JaPlus yang dipilih sedang nonaktif.');
      return;
    }
    if (selectedPkg.price <= 0) {
      setFormError('Harga paket JaPlus ini belum diatur oleh Owner.');
      return;
    }
    if (availableSlots <= 0) {
      setFormError(`SLOT PENUH untuk ${selectedPkg.name}. Silakan pilih durasi lain.`);
      return;
    }
    if (!robloxUsername.trim()) {
      setFormError('Masukkan Username Roblox (USN) Anda.');
      return;
    }
    if (!robloxPassword.trim()) {
      setFormError('Masukkan Password Roblox (PW) Anda untuk proses aktivasi JaPlus.');
      return;
    }
    if (!robloxBackupCode.trim()) {
      setFormError('Masukkan Kode Backup Roblox Anda agar proses verifikasi berjalan lancar.');
      return;
    }
    if (!whatsappNumber.trim() || whatsappNumber.trim().length < 9) {
      setFormError('Masukkan nomor WhatsApp aktif Anda.');
      return;
    }

    const chosenMethod = paymentMethods.find((m) => m.id === selectedPaymentId);

    onCreateOrder({
      returnPage: 'japlus',
      serviceType: 'japlus',
      serviceName: selectedPkg.name,
      packageId: selectedPkg.id,
      japlusDuration: selectedPkg.durationLabel,
      packagePriceSnapshot: selectedPkg.price,
      totalAmount: selectedPkg.price,
      robloxUsername,
      robloxPassword,
      robloxBackupCode,
      whatsappNumber,
      paymentMethodId: chosenMethod?.id || '',
      paymentMethodName: chosenMethod?.name || 'Belum Dipilih',
    });
  };

  return (
    <div className="space-y-10">
      <SectionHeader
        title="JAPLUS / JASA PLUS AKUN"
        subtitle="Pilih paket durasi JaPlus 1, 3, 6, atau 12 Bulan. Lengkapi data USN, PW, dan Kode Backup untuk diproses Admin."
        theme={theme}
      />

      <JaPlusPackagesGrid
        packages={packages}
        theme={theme}
        onSelectPackage={(pkg) => setSelectedPkgId(pkg.id)}
      />

      <form
        onSubmit={handleSubmit}
        className="rounded-3xl p-6 sm:p-8 border space-y-6"
        style={{ backgroundColor: theme.surface, borderColor: `${theme.primary}55` }}
      >
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-white/10 pb-4">
          <div>
            <h3 className="text-lg font-black uppercase">
              Checkout Paket: {selectedPkg?.name}
            </h3>
            <p className="text-xs opacity-70">
              Slot tersedia: {availableSlots > 0 ? `${availableSlots} Slot` : 'SLOT PENUH'} • Harga:{' '}
              {selectedPkg?.price > 0 ? formatRupiah(selectedPkg.price) : 'Belum diatur'}
            </p>
          </div>
          {!currentUser && (
            <button
              type="button"
              onClick={onNavigateLogin}
              className="text-xs font-extrabold underline"
              style={{ color: theme.accent }}
            >
              Login Google Sebelum Checkout →
            </button>
          )}
        </div>

        {formError && (
          <div className="p-4 rounded-2xl bg-red-950/70 border border-red-500/50 text-xs text-red-200 font-semibold">
            {formError}
          </div>
        )}

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-5">
          <div>
            <label className="block text-xs font-bold uppercase mb-2">
              Pilih Paket Durasi JaPlus
            </label>
            <select
              value={selectedPkgId}
              onChange={(e) => setSelectedPkgId(e.target.value)}
              className="w-full px-4 py-3.5 rounded-2xl bg-black/60 border border-white/15 text-sm font-bold focus:outline-none"
            >
              {packages.map((pkg) => {
                const slots = Math.max(0, pkg.totalSlots - pkg.filledSlots);
                return (
                  <option key={pkg.id} value={pkg.id}>
                    {pkg.name} — {pkg.price > 0 ? formatRupiah(pkg.price) : 'Belum diatur'} (
                    {slots > 0 ? `${slots} Slot` : 'SLOT PENUH'})
                  </option>
                );
              })}
            </select>
          </div>

          <div>
            <label className="block text-xs font-bold uppercase mb-2">
              Username Roblox (USN) *
            </label>
            <input
              type="text"
              required
              value={robloxUsername}
              onChange={(e) => setRobloxUsername(e.target.value)}
              placeholder="Masukkan Username Roblox"
              className="w-full px-4 py-3.5 rounded-2xl bg-black/50 border border-white/15 text-sm focus:outline-none"
            />
          </div>

          <div>
            <label className="block text-xs font-bold uppercase mb-2">
              Password Roblox (PW) *
            </label>
            <input
              type="text"
              required
              value={robloxPassword}
              onChange={(e) => setRobloxPassword(e.target.value)}
              placeholder="Masukkan Password Roblox"
              className="w-full px-4 py-3.5 rounded-2xl bg-black/50 border border-white/15 text-sm focus:outline-none"
            />
          </div>

          <div>
            <label className="block text-xs font-bold uppercase mb-2">
              Kode Backup Roblox *
            </label>
            <input
              type="text"
              required
              value={robloxBackupCode}
              onChange={(e) => setRobloxBackupCode(e.target.value)}
              placeholder="Contoh: 9X4K2M8P1Q"
              className="w-full px-4 py-3.5 rounded-2xl bg-black/50 border border-white/15 text-sm font-mono focus:outline-none"
            />
          </div>

          <div className="sm:col-span-2">
            <label className="block text-xs font-bold uppercase mb-2">
              Nomor WhatsApp Aktif *
            </label>
            <input
              type="tel"
              required
              value={whatsappNumber}
              onChange={(e) => setWhatsappNumber(e.target.value)}
              placeholder="Contoh: 081234567890"
              className="w-full px-4 py-3.5 rounded-2xl bg-black/50 border border-white/15 text-sm focus:outline-none"
            />
          </div>
        </div>

        <div>
          <label className="block text-xs font-bold uppercase tracking-wider mb-2">
            Metode Pembayaran
          </label>
          <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-2.5">
            {paymentMethods.map((pm) => (
              <button
                key={pm.id}
                type="button"
                onClick={() => setSelectedPaymentId(pm.id)}
                className="p-3 rounded-2xl border text-left transition"
                style={{
                  backgroundColor:
                    selectedPaymentId === pm.id ? `${theme.primary}25` : 'rgba(0,0,0,0.4)',
                  borderColor:
                    selectedPaymentId === pm.id ? theme.primary : 'rgba(255,255,255,0.1)',
                }}
              >
                <p className="text-xs font-black">{pm.name}</p>
                <p className="text-[10px] opacity-65 truncate mt-0.5">{pm.accountNumber}</p>
              </button>
            ))}
          </div>
        </div>

        <div className="p-5 rounded-2xl bg-black/60 border border-white/15 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
          <div>
            <p className="text-xs opacity-70">Total Pembayaran {selectedPkg?.name}</p>
            <p className="text-2xl sm:text-3xl font-black mt-1" style={{ color: theme.accent }}>
              {selectedPkg?.price > 0 ? formatRupiah(selectedPkg.price) : 'Belum diatur Owner'}
            </p>
          </div>
          <button
            type="submit"
            disabled={!selectedPkg?.active || availableSlots <= 0}
            className="px-7 py-4 rounded-2xl font-black text-sm uppercase tracking-wider transition disabled:opacity-40"
            style={{ backgroundColor: theme.button, color: theme.buttonText }}
          >
            {availableSlots <= 0 ? 'SLOT PENUH' : 'CHECKOUT PAKET JAPLUS'}
          </button>
        </div>
      </form>
    </div>
  );
}

function PaymentCornerSection({ store, theme, compact = false, onOpenFull }) {
  const [copiedId, setCopiedId] = useState(null);
  const activeMethods = store.paymentMethods.filter((m) => m.active);

  const handleCopy = (id, text) => {
    if (navigator.clipboard) {
      navigator.clipboard.writeText(text);
    }
    setCopiedId(id);
    setTimeout(() => setCopiedId(null), 2000);
  };

  return (
    <section className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <SectionHeader
          title="PAYMENT CORNER"
          subtitle="Terima kasih atas kepercayaanmu. Jangan lupa kirim bukti transfer setelah melakukan pembayaran."
          theme={theme}
        />
        {compact && onOpenFull && (
          <button
            onClick={onOpenFull}
            className="text-xs font-bold flex items-center gap-1 hover:underline"
            style={{ color: theme.accent }}
          >
            <span>Lihat Detail Payment Corner</span>
            <ChevronRight className="w-4 h-4" />
          </button>
        )}
      </div>

      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-5">
        {activeMethods.map((pm) => (
          <div
            key={pm.id}
            className="rounded-3xl p-6 border flex flex-col justify-between space-y-4"
            style={{
              backgroundColor: theme.surface,
              borderColor: `${theme.primary}50`,
            }}
          >
            <div className="space-y-3">
              <div className="flex items-center justify-between">
                <span className="text-lg font-black uppercase">{pm.name}</span>
                <span className="text-[10px] font-bold uppercase px-2.5 py-1 rounded-full bg-white/10">
                  {pm.type}
                </span>
              </div>

              {pm.type === 'qris' ? (
                <div className="space-y-2">
                  {pm.qrisImageUrl ? (
                    <div className="p-3 rounded-2xl bg-white flex items-center justify-center">
                      <img
                        src={pm.qrisImageUrl}
                        alt="QRIS Resmi PRESIDENCINA STORE"
                        className="max-h-60 w-auto object-contain rounded-xl"
                      />
                    </div>
                  ) : (
                    <div className="p-5 rounded-2xl bg-black/50 border border-dashed border-white/20 text-center text-xs opacity-75">
                      Gambar QRIS asli akan tampil setelah diunggah oleh Owner melalui Dashboard Owner.
                    </div>
                  )}
                </div>
              ) : (
                <div className="p-4 rounded-2xl bg-black/50 border border-white/10 flex items-center justify-between gap-2">
                  <div>
                    <p className="text-[11px] opacity-65">Nomor Rekening / Tujuan</p>
                    <p className="text-base sm:text-lg font-black font-mono tracking-wider mt-0.5">
                      {pm.accountNumber}
                    </p>
                    <p className="text-[11px] opacity-75 mt-0.5">a.n. {pm.accountHolder}</p>
                  </div>
                  <button
                    type="button"
                    onClick={() => handleCopy(pm.id, pm.accountNumber)}
                    className="p-2.5 rounded-xl bg-white/10 hover:bg-white/20 transition"
                    title="Salin Nomor"
                  >
                    {copiedId === pm.id ? (
                      <Check className="w-4 h-4 text-emerald-400" />
                    ) : (
                      <Copy className="w-4 h-4" />
                    )}
                  </button>
                </div>
              )}

              <p className="text-xs opacity-75 leading-relaxed">{pm.instructions}</p>
            </div>
          </div>
        ))}
      </div>

      <div
        className="rounded-2xl p-4 sm:p-5 border text-center text-xs sm:text-sm font-bold"
        style={{
          backgroundColor: `${theme.primary}20`,
          borderColor: `${theme.primary}60`,
        }}
      >
        “Terima kasih atas kepercayaanmu. Jangan lupa kirim bukti transfer setelah melakukan pembayaran.”
      </div>
    </section>
  );
}

function InvoiceDetailSection({ invoice, store, theme, onSubmitProof, onBackHome }) {
  const activeMethods = store.paymentMethods.filter((m) => m.active);
  const [selectedMethodId, setSelectedMethodId] = useState(
    invoice?.paymentMethodId || activeMethods[0]?.id || ''
  );
  const [proofPreview, setProofPreview] = useState(invoice?.paymentProofDataUrl || '');
  const [proofFileName, setProofFileName] = useState(invoice?.paymentProofFileName || '');

  if (!invoice) {
    return (
      <div
        className="rounded-3xl p-8 border text-center space-y-4"
        style={{ backgroundColor: theme.surface, borderColor: `${theme.primary}50` }}
      >
        <p className="text-base font-bold">Invoice tidak ditemukan.</p>
        <button
          onClick={onBackHome}
          className="px-5 py-3 rounded-2xl text-xs font-extrabold"
          style={{ backgroundColor: theme.button, color: theme.buttonText }}
        >
          Kembali ke Beranda
        </button>
      </div>
    );
  }

  const chosenMethod =
    store.paymentMethods.find((m) => m.id === selectedMethodId) || activeMethods[0];

  const isVerifiedForSellerChat = ['Pembayaran Berhasil', 'Sedang Diproses', 'Sukses'].includes(
    invoice.status
  );

  const whatsappMessage = `Halo Admin PRESIDENCINA STORE, saya sudah melakukan pembayaran dan ingin memproses pesanan saya.

Invoice: ${invoice.invoiceNumber}
Username Roblox: ${invoice.robloxUsername}
Layanan: ${invoice.serviceName}
Jumlah Robux/Paket: ${
    invoice.serviceType === 'japlus'
      ? invoice.serviceName
      : `${formatNumber(invoice.robuxAmount)} Robux`
  }
Durasi JaPlus: ${invoice.japlusDuration || '-'}
Total Pembayaran: ${formatRupiah(invoice.totalAmount)}

Mohon bantu proses pesanan saya. Terima kasih.`;

  const whatsappUrl = `https://wa.me/${store.siteSettings.whatsappWa}?text=${encodeURIComponent(
    whatsappMessage
  )}`;

  const handleFileChange = (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setProofFileName(file.name);
    const reader = new FileReader();
    reader.onload = () => {
      setProofPreview(reader.result);
    };
    reader.readAsDataURL(file);
  };

  const handleUploadSubmit = (e) => {
    e.preventDefault();
    if (!proofPreview) return;
    onSubmitProof(invoice.invoiceNumber, selectedMethodId, proofPreview, proofFileName);
  };

  return (
    <div className="space-y-8">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <SectionHeader
          title={`INVOICE ${invoice.invoiceNumber}`}
          subtitle={`Token Pelacakan Aman: ${invoice.trackingToken}`}
          theme={theme}
        />
        <OrderStatusPill status={invoice.status} />
      </div>

      {isVerifiedForSellerChat && (
        <div
          className="rounded-3xl p-6 sm:p-8 border space-y-4"
          style={{
            backgroundColor: 'rgba(16, 185, 129, 0.14)',
            borderColor: 'rgba(16, 185, 129, 0.55)',
          }}
        >
          <div className="flex items-start gap-3">
            <CheckCircle2 className="w-7 h-7 text-emerald-400 shrink-0 mt-0.5" />
            <div className="space-y-1">
              <h3 className="text-lg sm:text-xl font-black text-emerald-300">
                PEMBAYARAN TERVERIFIKASI!
              </h3>
              <p className="text-xs sm:text-sm opacity-90">
                Pembayaran Anda telah diverifikasi oleh Admin. Silakan klik tombol di bawah untuk langsung mengirim detail invoice ke WhatsApp Seller ({store.siteSettings.whatsappNumber}).
              </p>
            </div>
          </div>

          <a
            href={whatsappUrl}
            target="_blank"
            rel="noreferrer"
            className="w-full sm:w-auto inline-flex items-center justify-center gap-3 px-8 py-4 rounded-2xl bg-emerald-600 hover:bg-emerald-500 text-white font-black text-sm uppercase tracking-wider shadow-xl transition"
          >
            <MessageCircle className="w-5 h-5" />
            <span>CHAT SELLER SEKARANG</span>
          </a>
        </div>
      )}

      {invoice.rejectionReason && (
        <div className="p-4 rounded-2xl bg-red-950/75 border border-red-500/50 text-xs text-red-200 space-y-1">
          <p className="font-black uppercase">Alasan Penolakan Pembayaran:</p>
          <p>{invoice.rejectionReason}</p>
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-8">
        <div
          className="rounded-3xl p-6 sm:p-7 border space-y-4 text-xs sm:text-sm"
          style={{ backgroundColor: theme.surface, borderColor: `${theme.primary}55` }}
        >
          <h3 className="text-base font-black uppercase border-b border-white/10 pb-3">
            Rincian Transaksi
          </h3>
          <div className="space-y-2.5">
            <div className="flex justify-between">
              <span className="opacity-70">Nomor Invoice</span>
              <span className="font-mono font-bold">{invoice.invoiceNumber}</span>
            </div>
            <div className="flex justify-between">
              <span className="opacity-70">Token Verifikasi</span>
              <span className="font-mono font-bold text-amber-300">{invoice.trackingToken}</span>
            </div>
            <div className="flex justify-between">
              <span className="opacity-70">Nama Pelanggan</span>
              <span className="font-bold">{invoice.customerName}</span>
            </div>
            <div className="flex justify-between">
              <span className="opacity-70">Username Roblox</span>
              <span className="font-bold">{invoice.robloxUsername}</span>
            </div>
            <div className="flex justify-between">
              <span className="opacity-70">Layanan</span>
              <span className="font-bold">{invoice.serviceName}</span>
            </div>
            {invoice.serviceType !== 'japlus' ? (
              <>
                <div className="flex justify-between">
                  <span className="opacity-70">Jumlah Robux</span>
                  <span className="font-bold">{formatNumber(invoice.robuxAmount)} Robux</span>
                </div>
                <div className="flex justify-between">
                  <span className="opacity-70">Rate Saat Transaksi</span>
                  <span className="font-bold">{formatRupiah(invoice.rateSnapshot)} / Robux</span>
                </div>
              </>
            ) : (
              <div className="flex justify-between">
                <span className="opacity-70">Durasi JaPlus</span>
                <span className="font-bold">{invoice.japlusDuration}</span>
              </div>
            )}
            <div className="flex justify-between">
              <span className="opacity-70">Metode Pembayaran</span>
              <span className="font-bold">{invoice.paymentMethodName}</span>
            </div>
            <div className="flex justify-between">
              <span className="opacity-70">Waktu Transaksi</span>
              <span>{new Date(invoice.createdAt).toLocaleString('id-ID')}</span>
            </div>
            <div className="pt-3 border-t border-white/10 flex justify-between items-center">
              <span className="font-bold">Total Pembayaran</span>
              <span className="text-xl font-black" style={{ color: theme.accent }}>
                {formatRupiah(invoice.totalAmount)}
              </span>
            </div>
          </div>
        </div>

        <form
          onSubmit={handleUploadSubmit}
          className="rounded-3xl p-6 sm:p-7 border space-y-5"
          style={{ backgroundColor: theme.surface, borderColor: `${theme.primary}55` }}
        >
          <h3 className="text-base font-black uppercase border-b border-white/10 pb-3">
            Konfirmasi Pembayaran Manual
          </h3>

          <div>
            <label className="block text-xs font-bold uppercase mb-2">
              Metode Pembayaran Tujuan
            </label>
            <select
              value={selectedMethodId}
              onChange={(e) => setSelectedMethodId(e.target.value)}
              className="w-full px-4 py-3 rounded-2xl bg-black/55 border border-white/15 text-xs font-bold"
            >
              {activeMethods.map((pm) => (
                <option key={pm.id} value={pm.id}>
                  {pm.name} — {pm.accountNumber} ({pm.accountHolder})
                </option>
              ))}
            </select>
          </div>

          {chosenMethod && (
            <div className="p-4 rounded-2xl bg-black/45 border border-white/10 space-y-2 text-xs">
              <p className="font-black text-sm">{chosenMethod.name}</p>
              {chosenMethod.type === 'qris' && chosenMethod.qrisImageUrl ? (
                <div className="p-3 bg-white rounded-xl flex justify-center">
                  <img
                    src={chosenMethod.qrisImageUrl}
                    alt="QRIS"
                    className="max-h-52 object-contain"
                  />
                </div>
              ) : (
                <p className="font-mono text-base font-black" style={{ color: theme.accent }}>
                  {chosenMethod.accountNumber}
                </p>
              )}
              <p className="opacity-75">a.n. {chosenMethod.accountHolder}</p>
              <p className="opacity-70">{chosenMethod.instructions}</p>
            </div>
          )}

          <div>
            <label className="block text-xs font-bold uppercase mb-2">
              Unggah Bukti Transfer (Gambar / Screenshot) *
            </label>
            <label className="flex flex-col items-center justify-center p-5 rounded-2xl border-2 border-dashed border-white/20 hover:border-white/40 bg-black/40 cursor-pointer text-center gap-2 transition">
              <Upload className="w-6 h-6" style={{ color: theme.accent }} />
              <span className="text-xs font-bold">
                {proofFileName || 'Klik untuk memilih file bukti transfer'}
              </span>
              <input type="file" accept="image/*" onChange={handleFileChange} className="hidden" />
            </label>
            {proofPreview && (
              <img
                src={proofPreview}
                alt="Preview Bukti Transfer"
                className="mt-3 max-h-48 rounded-2xl border border-white/15 object-contain mx-auto"
              />
            )}
          </div>

          <button
            type="submit"
            disabled={!proofPreview}
            className="w-full py-4 rounded-2xl font-black text-xs uppercase tracking-wider transition disabled:opacity-40"
            style={{ backgroundColor: theme.button, color: theme.buttonText }}
          >
            KIRIM BUKTI PEMBAYARAN
          </button>
        </form>
      </div>
    </div>
  );
}

function OrderTrackingSection({ orders, currentUser, theme, onOpenInvoice }) {
  const [invoiceInput, setInvoiceInput] = useState('');
  const [tokenInput, setTokenInput] = useState('');
  const [foundOrder, setFoundOrder] = useState(null);
  const [errorMsg, setErrorMsg] = useState('');

  const handleTrack = (e) => {
    e.preventDefault();
    setErrorMsg('');
    setFoundOrder(null);

    const match = orders.find(
      (o) =>
        o.invoiceNumber.toLowerCase() === invoiceInput.trim().toLowerCase() &&
        o.trackingToken.toLowerCase() === tokenInput.trim().toLowerCase()
    );

    if (!match) {
      setErrorMsg(
        'Kombinasi Nomor Invoice dan Token Verifikasi tidak cocok. Periksa kembali detail pesanan Anda.'
      );
      return;
    }
    setFoundOrder(match);
  };

  return (
    <div className="space-y-8">
      <SectionHeader
        title="LACAK PESANAN AMAN"
        subtitle="Masukkan Nomor Invoice beserta Token Verifikasi unik untuk melihat status pesanan Anda."
        theme={theme}
      />

      <form
        onSubmit={handleTrack}
        className="rounded-3xl p-6 sm:p-8 border max-w-2xl space-y-5"
        style={{ backgroundColor: theme.surface, borderColor: `${theme.primary}55` }}
      >
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
          <div>
            <label className="block text-xs font-bold uppercase mb-2">Nomor Invoice</label>
            <input
              type="text"
              required
              value={invoiceInput}
              onChange={(e) => setInvoiceInput(e.target.value)}
              placeholder="PRC-261212-XXXXX"
              className="w-full px-4 py-3.5 rounded-2xl bg-black/50 border border-white/15 text-sm font-mono"
            />
          </div>
          <div>
            <label className="block text-xs font-bold uppercase mb-2">Token Verifikasi</label>
            <input
              type="text"
              required
              value={tokenInput}
              onChange={(e) => setTokenInput(e.target.value)}
              placeholder="12 Karakter Token"
              className="w-full px-4 py-3.5 rounded-2xl bg-black/50 border border-white/15 text-sm font-mono"
            />
          </div>
        </div>

        {errorMsg && <p className="text-xs text-red-400 font-semibold">{errorMsg}</p>}

        <button
          type="submit"
          className="px-6 py-3.5 rounded-2xl font-black text-xs uppercase flex items-center gap-2"
          style={{ backgroundColor: theme.button, color: theme.buttonText }}
        >
          <Search className="w-4 h-4" />
          <span>Lacak Pesanan</span>
        </button>
      </form>

      {foundOrder && (
        <div
          className="rounded-3xl p-6 border max-w-2xl space-y-4"
          style={{ backgroundColor: theme.surface, borderColor: `${theme.primary}66` }}
        >
          <div className="flex items-center justify-between">
            <span className="font-mono font-black text-base">{foundOrder.invoiceNumber}</span>
            <OrderStatusPill status={foundOrder.status} />
          </div>
          <div className="text-xs space-y-1.5 opacity-85">
            <p>
              Layanan: <strong>{foundOrder.serviceName}</strong>
            </p>
            <p>
              Username Roblox: <strong>{foundOrder.robloxUsername}</strong>
            </p>
            <p>
              Total: <strong>{formatRupiah(foundOrder.totalAmount)}</strong>
            </p>
          </div>
          {currentUser && currentUser.id === foundOrder.customerId && (
            <button
              onClick={() => onOpenInvoice(foundOrder.invoiceNumber)}
              className="px-4 py-2.5 rounded-xl text-xs font-extrabold"
              style={{ backgroundColor: theme.button, color: theme.buttonText }}
            >
              Buka Halaman Invoice Lengkap
            </button>
          )}
        </div>
      )}
    </div>
  );
}

function CustomerVouchSection({
  vouches,
  averageRating,
  theme,
  compact = false,
  onOpenAll,
  currentUser,
  userOrders = [],
  onSubmitVouch,
}) {
  const eligibleOrders = userOrders.filter((o) => o.status === 'Sukses' && !o.vouchSubmitted);
  const [selectedOrderInv, setSelectedOrderInv] = useState(eligibleOrders[0]?.invoiceNumber || '');
  const [rating, setRating] = useState(5);
  const [speedRating, setSpeedRating] = useState(5);
  const [friendlinessRating, setFriendlinessRating] = useState(5);
  const [qualityRating, setQualityRating] = useState(5);
  const [comment, setComment] = useState('');
  const [useAlias, setUseAlias] = useState(false);
  const [aliasName, setAliasName] = useState('');

  useEffect(() => {
    if (!selectedOrderInv && eligibleOrders.length > 0) {
      setSelectedOrderInv(eligibleOrders[0].invoiceNumber);
    }
  }, [eligibleOrders, selectedOrderInv]);

  const handleVouchForm = (e) => {
    e.preventDefault();
    if (!selectedOrderInv || !comment.trim() || !onSubmitVouch) return;
    onSubmitVouch({
      invoiceNumber: selectedOrderInv,
      rating,
      speedRating,
      friendlinessRating,
      qualityRating,
      comment,
      useAlias,
      aliasName,
    });
    setComment('');
  };

  const displayedVouches = compact ? vouches.slice(0, 3) : vouches;

  return (
    <section className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h2 className="text-xl sm:text-2xl font-black uppercase flex items-center gap-2">
            <Star className="w-6 h-6" style={{ color: theme.accent }} />
            <span>CUSTOMER VOUCH</span>
          </h2>
          <p className="text-xs opacity-75 mt-1">
            Rata-rata Rating: <strong>{averageRating} / 5.0</strong> • Total Vouch Terverifikasi:{' '}
            <strong>{vouches.length}</strong>
          </p>
        </div>
        {compact && onOpenAll && (
          <button
            onClick={onOpenAll}
            className="text-xs font-bold flex items-center gap-1 hover:underline"
            style={{ color: theme.accent }}
          >
            <span>Semua Vouch</span>
            <ChevronRight className="w-4 h-4" />
          </button>
        )}
      </div>

      {!compact && currentUser && eligibleOrders.length > 0 && (
        <form
          onSubmit={handleVouchForm}
          className="rounded-3xl p-6 border space-y-4"
          style={{ backgroundColor: theme.surface, borderColor: `${theme.primary}66` }}
        >
          <h3 className="text-base font-black uppercase">Berikan Customer Vouch Anda</h3>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 text-xs">
            <div>
              <label className="block font-bold mb-1.5">Pilih Transaksi Sukses</label>
              <select
                value={selectedOrderInv}
                onChange={(e) => setSelectedOrderInv(e.target.value)}
                className="w-full px-3.5 py-3 rounded-xl bg-black/50 border border-white/15"
              >
                {eligibleOrders.map((ord) => (
                  <option key={ord.invoiceNumber} value={ord.invoiceNumber}>
                    {ord.invoiceNumber} — {ord.serviceName}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label className="block font-bold mb-1.5">Rating Utama (1–5 Bintang)</label>
              <select
                value={rating}
                onChange={(e) => setRating(Number(e.target.value))}
                className="w-full px-3.5 py-3 rounded-xl bg-black/50 border border-white/15"
              >
                {[5, 4, 3, 2, 1].map((n) => (
                  <option key={n} value={n}>
                    {n} Bintang
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label className="block font-bold mb-1.5">Kecepatan Pelayanan (1–5)</label>
              <input
                type="number"
                min="1"
                max="5"
                value={speedRating}
                onChange={(e) => setSpeedRating(Number(e.target.value))}
                className="w-full px-3.5 py-2.5 rounded-xl bg-black/50 border border-white/15"
              />
            </div>
            <div>
              <label className="block font-bold mb-1.5">Keramahan Admin & Kualitas (1–5)</label>
              <div className="grid grid-cols-2 gap-2">
                <input
                  type="number"
                  min="1"
                  max="5"
                  value={friendlinessRating}
                  onChange={(e) => setFriendlinessRating(Number(e.target.value))}
                  className="w-full px-3 py-2.5 rounded-xl bg-black/50 border border-white/15"
                />
                <input
                  type="number"
                  min="1"
                  max="5"
                  value={qualityRating}
                  onChange={(e) => setQualityRating(Number(e.target.value))}
                  className="w-full px-3 py-2.5 rounded-xl bg-black/50 border border-white/15"
                />
              </div>
            </div>
          </div>

          <textarea
            required
            rows={3}
            value={comment}
            onChange={(e) => setComment(e.target.value)}
            placeholder="Tulis testimoni jujur Anda tentang pelayanan PRESIDENCINA STORE..."
            className="w-full px-4 py-3 rounded-2xl bg-black/50 border border-white/15 text-xs"
          />

          <div className="flex flex-wrap items-center justify-between gap-3">
            <label className="flex items-center gap-2 text-xs">
              <input
                type="checkbox"
                checked={useAlias}
                onChange={(e) => setUseAlias(e.target.checked)}
              />
              <span>Gunakan Nama Samaran</span>
            </label>
            {useAlias && (
              <input
                type="text"
                value={aliasName}
                onChange={(e) => setAliasName(e.target.value)}
                placeholder="Nama samaran..."
                className="px-3 py-2 rounded-xl bg-black/50 border border-white/15 text-xs"
              />
            )}
            <button
              type="submit"
              className="px-6 py-3 rounded-2xl font-black text-xs uppercase"
              style={{ backgroundColor: theme.button, color: theme.buttonText }}
            >
              BERIKAN VOUCH
            </button>
          </div>
        </form>
      )}

      {displayedVouches.length === 0 ? (
        <div
          className="rounded-3xl p-8 border text-center text-xs opacity-75"
          style={{ backgroundColor: theme.surface, borderColor: `${theme.primary}40` }}
        >
          Belum ada Customer Vouch yang disetujui. Vouch berasal 100% dari pelanggan dengan transaksi sukses.
        </div>
      ) : (
        <div className="grid grid-cols-1 gap-4">
          {displayedVouches.map((v) => (
            <div
              key={v.id}
              className="rounded-2xl p-5 border space-y-2"
              style={{ backgroundColor: theme.surface, borderColor: `${theme.primary}45` }}
            >
              <div className="flex items-center justify-between">
                <div>
                  <p className="text-sm font-black">{v.displayName}</p>
                  <p className="text-[11px] opacity-65">
                    {v.serviceName} • {new Date(v.createdAt).toLocaleDateString('id-ID')}
                  </p>
                </div>
                <div className="flex items-center gap-1 text-amber-400 text-xs font-black">
                  <Star className="w-4 h-4 fill-current" />
                  <span>{v.rating}.0</span>
                </div>
              </div>
              <p className="text-xs opacity-85 leading-relaxed">“{v.comment}”</p>
            </div>
          ))}
        </div>
      )}
    </section>
  );
}

function LeaderboardSection({ orders, theme, compact = false, onOpenAll }) {
  const [period, setPeriod] = useState('all');

  const leaderboardList = useMemo(() => {
    const now = Date.now();
    const weekMs = 7 * 24 * 60 * 60 * 1000;
    const monthMs = 30 * 24 * 60 * 60 * 1000;

    const validOrders = orders.filter((o) => {
      if (o.status !== 'Sukses') return false;
      if (o.serviceType === 'japlus' || (Number(o.robuxAmount) || 0) <= 0) return false;
      const ts = new Date(o.createdAt).getTime();
      if (period === 'weekly') return now - ts <= weekMs;
      if (period === 'monthly') return now - ts <= monthMs;
      return true;
    });

    const grouped = new Map();
    validOrders.forEach((o) => {
      const key = o.customerId || o.robloxUsername.toLowerCase();
      const existing = grouped.get(key) || {
        key,
        displayName: o.robloxUsername,
        totalRobux: 0,
      };
      existing.totalRobux += Number(o.robuxAmount) || 0;
      grouped.set(key, existing);
    });

    return Array.from(grouped.values())
      .sort((a, b) => b.totalRobux - a.totalRobux)
      .slice(0, 10);
  }, [orders, period]);

  const displayed = compact ? leaderboardList.slice(0, 5) : leaderboardList;

  return (
    <section className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h2 className="text-xl sm:text-2xl font-black uppercase flex items-center gap-2">
            <Trophy className="w-6 h-6 text-amber-400" />
            <span>TOP LEADERBOARD</span>
          </h2>
          <p className="text-xs opacity-75 mt-1">
            Peringkat Top 10 pembeli berdasarkan total Robux dari transaksi berstatus Sukses.
          </p>
        </div>
        {compact && onOpenAll && (
          <button
            onClick={onOpenAll}
            className="text-xs font-bold flex items-center gap-1 hover:underline"
            style={{ color: theme.accent }}
          >
            <span>Top 10 Lengkap</span>
            <ChevronRight className="w-4 h-4" />
          </button>
        )}
      </div>

      <div className="flex gap-2">
        {[
          { id: 'weekly', label: 'Mingguan' },
          { id: 'monthly', label: 'Bulanan' },
          { id: 'all', label: 'Sepanjang Waktu' },
        ].map((tab) => (
          <button
            key={tab.id}
            onClick={() => setPeriod(tab.id)}
            className="px-3.5 py-2 rounded-xl text-xs font-bold border transition"
            style={{
              backgroundColor: period === tab.id ? `${theme.primary}30` : 'rgba(255,255,255,0.04)',
              borderColor: period === tab.id ? theme.primary : 'rgba(255,255,255,0.1)',
            }}
          >
            {tab.label}
          </button>
        ))}
      </div>

      {displayed.length === 0 ? (
        <div
          className="rounded-3xl p-8 border text-center text-xs opacity-75"
          style={{ backgroundColor: theme.surface, borderColor: `${theme.primary}40` }}
        >
          Belum ada transaksi Robux sukses pada periode ini. Peringkat dihitung otomatis dari transaksi asli.
        </div>
      ) : (
        <div className="space-y-2.5">
          {displayed.map((entry, idx) => {
            const rank = idx + 1;
            const medalColor =
              rank === 1
                ? 'text-amber-400'
                : rank === 2
                ? 'text-slate-300'
                : rank === 3
                ? 'text-amber-600'
                : 'opacity-65';
            return (
              <div
                key={entry.key}
                className="rounded-2xl p-4 border flex items-center justify-between"
                style={{ backgroundColor: theme.surface, borderColor: `${theme.primary}45` }}
              >
                <div className="flex items-center gap-3">
                  <span className={`w-7 text-center font-black text-sm ${medalColor}`}>
                    #{rank}
                  </span>
                  <span className="font-bold text-sm">{entry.displayName}</span>
                </div>
                <span className="font-black text-xs sm:text-sm" style={{ color: theme.accent }}>
                  {formatNumber(entry.totalRobux)} Robux
                </span>
              </div>
            );
          })}
        </div>
      )}
    </section>
  );
}

function LiveChatSection({ messages, currentUser, siteSettings, theme, onSendMessage }) {
  const [text, setText] = useState('');

  const handleSubmit = (e) => {
    e.preventDefault();
    if (!text.trim()) return;
    onSendMessage(text);
    setText('');
  };

  return (
    <div className="space-y-6 max-w-4xl mx-auto">
      <SectionHeader
        title="LIVE CHAT PELANGGAN"
        subtitle="Hubungi Admin PRESIDENCINA STORE secara langsung."
        theme={theme}
      />

      <div
        className="rounded-2xl p-4 border flex flex-col sm:flex-row sm:items-center justify-between gap-3"
        style={{ backgroundColor: `${theme.primary}20`, borderColor: `${theme.primary}60` }}
      >
        <p className="text-xs leading-relaxed">
          “Apabila admin tidak merespons atau slow response melalui Live Chat, silakan langsung hubungi WhatsApp kami.”
        </p>
        <a
          href={`https://wa.me/${siteSettings.whatsappWa}`}
          target="_blank"
          rel="noreferrer"
          className="px-5 py-2.5 rounded-xl bg-emerald-600 hover:bg-emerald-500 text-white font-black text-xs uppercase shrink-0 text-center"
        >
          CHAT VIA WHATSAPP
        </a>
      </div>

      <div
        className="rounded-3xl border overflow-hidden flex flex-col h-[28rem]"
        style={{ backgroundColor: theme.surface, borderColor: `${theme.primary}55` }}
      >
        <div className="flex-1 p-5 overflow-y-auto space-y-3">
          {messages.length === 0 ? (
            <p className="text-xs opacity-65 text-center my-auto pt-24">
              Belum ada pesan. Mulai percakapan dengan mengirim pesan di bawah.
            </p>
          ) : (
            messages.map((m) => (
              <div
                key={m.id}
                className={`flex flex-col max-w-md rounded-2xl p-3.5 text-xs ${
                  m.senderRole === 'owner'
                    ? 'mr-auto bg-red-950/70 border border-red-500/40'
                    : 'ml-auto bg-white/10 border border-white/15'
                }`}
              >
                <span className="font-black text-[11px] opacity-75 mb-1">
                  {m.senderName} • {new Date(m.createdAt).toLocaleTimeString('id-ID')}
                </span>
                <p className="leading-relaxed">{m.text}</p>
              </div>
            ))
          )}
        </div>

        <form
          onSubmit={handleSubmit}
          className="p-3.5 border-t border-white/10 flex items-center gap-2 bg-black/40"
        >
          <input
            type="text"
            value={text}
            onChange={(e) => setText(e.target.value)}
            placeholder={
              currentUser
                ? `Kirim pesan sebagai ${currentUser.name}...`
                : 'Tulis pertanyaan Anda untuk Admin...'
            }
            className="flex-1 px-4 py-3 rounded-2xl bg-black/50 border border-white/15 text-xs focus:outline-none"
          />
          <button
            type="submit"
            className="px-5 py-3 rounded-2xl font-black text-xs flex items-center gap-1.5"
            style={{ backgroundColor: theme.button, color: theme.buttonText }}
          >
            <Send className="w-4 h-4" />
            <span>Kirim</span>
          </button>
        </form>
      </div>
    </div>
  );
}

function CustomerProfileSection({
  currentUser,
  orders,
  theme,
  onLoginRedirect,
  onLogout,
  onOpenInvoice,
  onNavigateVouch,
  onNavigateOwner,
}) {
  if (!currentUser) {
    return (
      <div
        className="rounded-3xl p-8 border text-center space-y-4 max-w-lg mx-auto"
        style={{ backgroundColor: theme.surface, borderColor: `${theme.primary}55` }}
      >
        <p className="text-sm font-bold">Anda belum login ke akun Google.</p>
        <button
          onClick={onLoginRedirect}
          className="px-6 py-3 rounded-2xl font-black text-xs uppercase"
          style={{ backgroundColor: theme.button, color: theme.buttonText }}
        >
          Login Sekarang
        </button>
      </div>
    );
  }

  return (
    <div className="space-y-8">
      <div
        className="rounded-3xl p-6 sm:p-8 border flex flex-col sm:flex-row sm:items-center justify-between gap-6"
        style={{ backgroundColor: theme.surface, borderColor: `${theme.primary}60` }}
      >
        <div className="flex items-center gap-4">
          <img
            src={currentUser.avatarUrl}
            alt={currentUser.name}
            className="w-16 h-16 rounded-2xl object-cover border-2"
            style={{ borderColor: theme.primary }}
          />
          <div className="space-y-1">
            <div className="flex items-center gap-2">
              <h2 className="text-xl font-black">{currentUser.name}</h2>
              <span
                className="px-2.5 py-0.5 rounded-full text-[10px] font-black uppercase border"
                style={{
                  backgroundColor: `${theme.primary}25`,
                  borderColor: theme.primary,
                  color: theme.accent,
                }}
              >
                {currentUser.role === 'OWNER' ? 'OWNER' : 'PELANGGAN'}
              </span>
            </div>
            <p className="text-xs opacity-75">{currentUser.email}</p>
            <p className="text-[11px] font-mono opacity-60">ID: {currentUser.id}</p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          {currentUser.role === 'OWNER' && (
            <button
              onClick={onNavigateOwner}
              className="px-4 py-2.5 rounded-xl font-black text-xs uppercase flex items-center gap-1.5"
              style={{ backgroundColor: theme.button, color: theme.buttonText }}
            >
              <Crown className="w-4 h-4" />
              <span>Dashboard Owner</span>
            </button>
          )}
          <button
            onClick={onLogout}
            className="px-4 py-2.5 rounded-xl font-bold text-xs border border-red-500/40 text-red-300 hover:bg-red-500/20"
          >
            Logout
          </button>
        </div>
      </div>

      <div className="space-y-4">
        <h3 className="text-lg font-black uppercase">Riwayat Transaksi Saya</h3>
        {orders.length === 0 ? (
          <div
            className="rounded-3xl p-8 border text-center text-xs opacity-75"
            style={{ backgroundColor: theme.surface, borderColor: `${theme.primary}40` }}
          >
            Anda belum memiliki riwayat transaksi.
          </div>
        ) : (
          <div className="space-y-3">
            {orders.map((ord) => (
              <div
                key={ord.invoiceNumber}
                className="rounded-2xl p-5 border flex flex-col sm:flex-row sm:items-center justify-between gap-4"
                style={{ backgroundColor: theme.surface, borderColor: `${theme.primary}45` }}
              >
                <div className="space-y-1">
                  <div className="flex items-center gap-2.5">
                    <span className="font-mono font-black text-sm">{ord.invoiceNumber}</span>
                    <OrderStatusPill status={ord.status} />
                  </div>
                  <p className="text-xs opacity-80">
                    {ord.serviceName} • Username: <strong>{ord.robloxUsername}</strong> • Total:{' '}
                    <strong>{formatRupiah(ord.totalAmount)}</strong>
                  </p>
                </div>

                <div className="flex items-center gap-2">
                  {ord.status === 'Sukses' && !ord.vouchSubmitted && (
                    <button
                      onClick={onNavigateVouch}
                      className="px-3.5 py-2 rounded-xl text-xs font-extrabold bg-amber-500/20 text-amber-300 border border-amber-500/40"
                    >
                      BERIKAN VOUCH
                    </button>
                  )}
                  <button
                    onClick={() => onOpenInvoice(ord.invoiceNumber)}
                    className="px-4 py-2 rounded-xl text-xs font-extrabold"
                    style={{ backgroundColor: theme.button, color: theme.buttonText }}
                  >
                    Detail Invoice
                  </button>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}

function LoginAuthSection({ theme, onLoginSuccess }) {
  const [showGoogleForm, setShowGoogleForm] = useState(false);
  const [gmailInput, setGmailInput] = useState('');
  const [passwordInput, setPasswordInput] = useState('');
  const [authError, setAuthError] = useState('');

  const handleGoogleSubmit = (e) => {
    e.preventDefault();
    setAuthError('');

    const normalizedEmail = gmailInput.trim().toLowerCase();
    if (!normalizedEmail || !normalizedEmail.includes('@')) {
      setAuthError('Masukkan alamat Gmail yang valid.');
      return;
    }
    if (!passwordInput.trim()) {
      setAuthError('Masukkan kata sandi akun Google Anda.');
      return;
    }

    if (isOwnerEmail(normalizedEmail)) {
      if (passwordInput !== OWNER_VERIFICATION_SECRET) {
        setAuthError('Kata sandi verifikasi akun Owner tidak sesuai.');
        return;
      }
      onLoginSuccess({
        id: 'OWNER-PRESIDENCINA-001',
        name: 'Owner PRESIDENCINA STORE',
        email: normalizedEmail,
      });
      return;
    }

    onLoginSuccess({
      id: `CUST-${btoa(normalizedEmail).replace(/[^a-zA-Z0-9]/g, '').slice(0, 10)}`,
      name: normalizedEmail.split('@')[0],
      email: normalizedEmail,
    });
  };

  return (
    <div className="max-w-md mx-auto py-6">
      <div
        className="rounded-3xl p-8 border space-y-6 text-center"
        style={{
          backgroundColor: theme.surface,
          borderColor: `${theme.primary}66`,
          boxShadow: `0 25px 60px -15px ${theme.glow}`,
        }}
      >
        <div
          className="w-16 h-16 rounded-2xl mx-auto flex items-center justify-center border"
          style={{
            backgroundColor: theme.background,
            borderColor: theme.primary,
            boxShadow: `0 0 25px ${theme.glow}`,
          }}
        >
          <GothicBatOrnament color={theme.accent} className="w-11 h-11" />
        </div>

        <div className="space-y-2">
          <h1 className="text-2xl font-black uppercase tracking-wide">
            LOGIN PRESIDENCINA STORE
          </h1>
          <p className="text-xs opacity-75 leading-relaxed">
            Masuk menggunakan akun Google Anda untuk melanjutkan transaksi, melacak pesanan, atau mengakses sistem terverifikasi.
          </p>
        </div>

        {!showGoogleForm ? (
          <button
            type="button"
            onClick={() => setShowGoogleForm(true)}
            className="w-full py-4 px-5 rounded-2xl bg-white text-zinc-900 hover:bg-zinc-100 font-black text-xs uppercase tracking-wider flex items-center justify-center gap-3 shadow-xl transition"
          >
            <svg className="w-5 h-5" viewBox="0 0 24 24">
              <path
                fill="#4285F4"
                d="M23.745 12.27c0-.7-.06-1.4-.19-2.07H12v4.51h6.6c-.29 1.52-1.14 2.82-2.4 3.68v3.05h3.88c2.27-2.09 3.665-5.17 3.665-9.17Z"
              />
              <path
                fill="#34A853"
                d="M12 24c3.24 0 5.95-1.08 7.93-2.91l-3.88-3.05c-1.08.72-2.45 1.16-4.05 1.16-3.12 0-5.77-2.11-6.72-4.96H1.29v3.14C3.26 21.3 7.31 24 12 24Z"
              />
              <path
                fill="#FBBC05"
                d="M5.28 14.24c-.24-.72-.38-1.49-.38-2.24s.14-1.52.38-2.24V6.62H1.29C.47 8.24 0 10.06 0 12s.47 3.76 1.29 5.38l3.99-3.14Z"
              />
              <path
                fill="#EA4335"
                d="M12 4.75c1.77 0 3.35.61 4.6 1.8l3.42-3.42C17.95 1.19 15.24 0 12 0 7.31 0 3.26 2.7 1.29 6.62l3.99 3.14c.95-2.85 3.6-4.96 6.72-4.96Z"
              />
            </svg>
            <span>LANJUTKAN DENGAN GOOGLE</span>
          </button>
        ) : (
          <form onSubmit={handleGoogleSubmit} className="space-y-4 text-left">
            {authError && (
              <div className="p-3 rounded-xl bg-red-950/80 border border-red-500/50 text-xs text-red-200 font-semibold">
                {authError}
              </div>
            )}

            <div>
              <label className="block text-xs font-bold uppercase mb-1.5">Alamat Gmail</label>
              <input
                type="email"
                required
                value={gmailInput}
                onChange={(e) => setGmailInput(e.target.value)}
                placeholder="nama@gmail.com"
                className="w-full px-4 py-3.5 rounded-2xl bg-black/55 border border-white/15 text-sm focus:outline-none"
              />
            </div>

            <div>
              <label className="block text-xs font-bold uppercase mb-1.5">Password</label>
              <input
                type="password"
                required
                value={passwordInput}
                onChange={(e) => setPasswordInput(e.target.value)}
                placeholder="Masukkan kata sandi"
                className="w-full px-4 py-3.5 rounded-2xl bg-black/55 border border-white/15 text-sm focus:outline-none"
              />
            </div>

            <button
              type="submit"
              className="w-full py-4 rounded-2xl font-black text-xs uppercase tracking-wider transition"
              style={{ backgroundColor: theme.button, color: theme.buttonText }}
            >
              VERIFIKASI & MASUK GOOGLE
            </button>
          </form>
        )}
      </div>
    </div>
  );
}

function OwnerDashboardSection({
  store,
  setStore,
  metrics,
  theme,
  currentUser,
  onUpdateOrderStatus,
  onSendOwnerChat,
  onPreviewTheme,
  appendAdminLog,
  addToast,
}) {
  const [ownerTab, setOwnerTab] = useState('overview');

  if (!currentUser || currentUser.role !== 'OWNER' || !isOwnerEmail(currentUser.email)) {
    return (
      <div className="p-8 rounded-3xl bg-red-950/60 border border-red-500/40 text-center text-sm font-bold text-red-200">
        Akses Ditolak: Halaman ini hanya dapat diakses oleh Owner terverifikasi.
      </div>
    );
  }

  const [visendDraft, setVisendDraft] = useState({ ...store.services.visend });
  const [payoutDraft, setPayoutDraft] = useState({ ...store.services.payout });
  const [japlusDrafts, setJaplusDrafts] = useState([...store.japlusPackages]);
  const [paymentDrafts, setPaymentDrafts] = useState([...store.paymentMethods]);
  const [siteForm, setSiteForm] = useState({ ...store.siteSettings });
  const [customThemeDraft, setCustomThemeDraft] = useState({
    ...store.themeSettings.customTheme,
  });
  const [ownerChatReply, setOwnerChatReply] = useState('');
  const [orderRejectionNotes, setOrderRejectionNotes] = useState({});
  const [orderAdminNotes, setOrderAdminNotes] = useState({});

  const saveServiceConfig = (key, draft) => {
    const cleanStock = Math.max(0, Number(draft.stock) || 0);
    const cleanRate = Math.max(0, Number(draft.ratePerRobux) || 0);
    const cleanMin = Math.max(1, Number(draft.minPurchase) || 100);
    const cleanMax = Math.max(cleanMin, Number(draft.maxPurchase) || 50000);

    setStore((prev) => ({
      ...prev,
      services: {
        ...prev.services,
        [key]: {
          ...prev.services[key],
          ...draft,
          stock: cleanStock,
          ratePerRobux: cleanRate,
          minPurchase: cleanMin,
          maxPurchase: cleanMax,
        },
      },
      stockLogs: [
        {
          id: `STK-${Date.now()}`,
          timestamp: new Date().toISOString(),
          item: draft.name,
          change: cleanStock - prev.services[key].stock,
          remaining: cleanStock,
          reason: 'Pengaturan Manual Owner',
        },
        ...prev.stockLogs,
      ],
    }));

    appendAdminLog(
      `Simpan ${draft.name}`,
      `Rate: ${formatRupiah(cleanRate)}, Stok: ${formatNumber(cleanStock)}, Status: ${
        draft.active ? 'Aktif' : 'Nonaktif'
      }`
    );
    addToast('Perubahan Tersimpan', `${draft.name} berhasil diperbarui ke database.`, 'success');
  };

  const saveJaPlusPackage = (pkgDraft) => {
    const cleanPrice = Math.max(0, Number(pkgDraft.price) || 0);
    const cleanTotal = Math.max(0, Number(pkgDraft.totalSlots) || 0);
    const cleanFilled = Math.min(cleanTotal, Math.max(0, Number(pkgDraft.filledSlots) || 0));

    setStore((prev) => ({
      ...prev,
      japlusPackages: prev.japlusPackages.map((p) =>
        p.id === pkgDraft.id
          ? {
              ...p,
              ...pkgDraft,
              price: cleanPrice,
              totalSlots: cleanTotal,
              filledSlots: cleanFilled,
            }
          : p
      ),
    }));

    appendAdminLog(
      `Simpan ${pkgDraft.name}`,
      `Harga: ${formatRupiah(cleanPrice)}, Slot Tersedia: ${cleanTotal - cleanFilled}/${cleanTotal}`
    );
    addToast('Paket JaPlus Diperbarui', `${pkgDraft.name} berhasil disimpan.`, 'success');
  };

  const handleQrisUpload = (pmId, file) => {
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      setPaymentDrafts((prev) =>
        prev.map((m) => (m.id === pmId ? { ...m, qrisImageUrl: reader.result } : m))
      );
    };
    reader.readAsDataURL(file);
  };

  const savePaymentMethods = () => {
    setStore((prev) => ({
      ...prev,
      paymentMethods: paymentDrafts,
    }));
    appendAdminLog('Update Payment Corner', 'Owner memperbarui metode pembayaran & QRIS.');
    addToast('Payment Corner Disimpan', 'Seluruh metode pembayaran berhasil diperbarui.', 'success');
  };

  const saveSiteSettings = (e) => {
    e.preventDefault();
    setStore((prev) => ({
      ...prev,
      siteSettings: siteForm,
    }));
    appendAdminLog('Update Pengaturan Website', 'Identitas website, kontak, dan Discord diperbarui.');
    addToast('Pengaturan Website Disimpan', 'Perubahan tampilan & kontak telah aktif.', 'success');
  };

  const applyThemePreset = (themeId) => {
    setStore((prev) => ({
      ...prev,
      themeSettings: {
        ...prev.themeSettings,
        activeThemeId: themeId,
      },
    }));
    onPreviewTheme(null);
    appendAdminLog('Ganti Tema Website', `Tema aktif diubah ke ${themeId}`);
    addToast('Tema Diterapkan', 'Tema website berhasil disimpan dan berlaku untuk pengunjung.', 'success');
  };

  const saveCustomTheme = () => {
    setStore((prev) => ({
      ...prev,
      themeSettings: {
        activeThemeId: 'custom',
        customTheme: customThemeDraft,
      },
    }));
    onPreviewTheme(null);
    appendAdminLog('Simpan Custom Color', 'Owner menerapkan palet warna kustom.');
    addToast('Custom Color Disimpan', 'Tema kustom berhasil diterapkan.', 'success');
  };

  return (
    <div className="space-y-8">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <SectionHeader
          title="DASHBOARD OWNER"
          subtitle={`Kendali penuh PRESIDENCINA STORE • Terverifikasi: ${currentUser.email}`}
          theme={theme}
        />
      </div>

      <div className="flex flex-wrap gap-2">
        {[
          { id: 'overview', label: 'Ringkasan & Grafik' },
          { id: 'pricing-stock', label: 'Manajemen Harga & Stok' },
          { id: 'japlus-mgmt', label: 'Manajemen Paket JaPlus' },
          { id: 'orders', label: `Manajemen Pesanan (${store.orders.length})` },
          { id: 'payments', label: 'Payment Corner' },
          { id: 'vouches', label: `Moderasi Vouch (${store.vouches.length})` },
          { id: 'themes', label: 'Tema & Custom Color' },
          { id: 'chat', label: 'Live Chat Admin' },
          { id: 'settings', label: 'Pengaturan Website & SQL' },
        ].map((t) => (
          <button
            key={t.id}
            onClick={() => setOwnerTab(t.id)}
            className="px-4 py-2.5 rounded-2xl text-xs font-extrabold border transition"
            style={{
              backgroundColor: ownerTab === t.id ? theme.button : theme.surface,
              color: ownerTab === t.id ? theme.buttonText : theme.text,
              borderColor: ownerTab === t.id ? theme.primary : 'rgba(255,255,255,0.12)',
            }}
          >
            {t.label}
          </button>
        ))}
      </div>

      {ownerTab === 'overview' && (
        <div className="space-y-6">
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-4">
            {[
              { label: 'Total Omzet (Sukses)', value: formatRupiah(metrics.totalRevenue) },
              { label: 'Total Transaksi', value: formatNumber(metrics.totalTransactions) },
              { label: 'Total Pelanggan', value: formatNumber(metrics.totalCustomers) },
              { label: 'Pesanan Sukses', value: formatNumber(metrics.successCount) },
              { label: 'Menunggu Pembayaran', value: formatNumber(metrics.waitingPayment) },
              { label: 'Menunggu Verifikasi', value: formatNumber(metrics.waitingVerification) },
              { label: 'Sedang Diproses', value: formatNumber(metrics.processingOrders) },
              {
                label: 'Stok Visend / Payout',
                value: `${formatNumber(metrics.visendStock)} / ${formatNumber(metrics.payoutStock)} R$`,
              },
            ].map((stat, idx) => (
              <div
                key={idx}
                className="rounded-2xl p-5 border"
                style={{ backgroundColor: theme.surface, borderColor: `${theme.primary}45` }}
              >
                <p className="text-[11px] opacity-70">{stat.label}</p>
                <p className="text-lg sm:text-xl font-black mt-1" style={{ color: theme.accent }}>
                  {stat.value}
                </p>
              </div>
            ))}
          </div>

          <div
            className="rounded-3xl p-6 border space-y-3"
            style={{ backgroundColor: theme.surface, borderColor: `${theme.primary}45` }}
          >
            <h3 className="text-sm font-black uppercase">
              Ringkasan Slot JaPlus (Total: {metrics.totalJaPlusSlots} | Terisi:{' '}
              {metrics.filledJaPlusSlots} | Tersedia: {metrics.availableJaPlusSlots})
            </h3>
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 text-xs">
              {store.japlusPackages.map((pkg) => (
                <div key={pkg.id} className="p-4 rounded-2xl bg-black/45 border border-white/10">
                  <p className="font-black">{pkg.name}</p>
                  <p className="opacity-75 mt-1">Harga: {formatRupiah(pkg.price)}</p>
                  <p className="opacity-75">
                    Slot Tersedia: {Math.max(0, pkg.totalSlots - pkg.filledSlots)} / {pkg.totalSlots}
                  </p>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}

      {ownerTab === 'pricing-stock' && (
        <div className="space-y-8">
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            <div
              className="rounded-3xl p-6 border space-y-4 text-xs"
              style={{ backgroundColor: theme.surface, borderColor: `${theme.primary}55` }}
            >
              <div className="flex items-center justify-between">
                <h3 className="text-lg font-black uppercase">1. Robux Visend</h3>
                <label className="flex items-center gap-2 font-bold">
                  <input
                    type="checkbox"
                    checked={visendDraft.active}
                    onChange={(e) => setVisendDraft({ ...visendDraft, active: e.target.checked })}
                  />
                  <span>Layanan Aktif</span>
                </label>
              </div>

              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block opacity-75 mb-1">Rate per 1 Robux (Rp)</label>
                  <input
                    type="number"
                    min="0"
                    value={visendDraft.ratePerRobux}
                    onChange={(e) =>
                      setVisendDraft({ ...visendDraft, ratePerRobux: Number(e.target.value) })
                    }
                    className="w-full px-3.5 py-2.5 rounded-xl bg-black/50 border border-white/15 font-bold"
                  />
                </div>
                <div>
                  <label className="block opacity-75 mb-1">Stok Robux Visend</label>
                  <input
                    type="number"
                    min="0"
                    value={visendDraft.stock}
                    onChange={(e) =>
                      setVisendDraft({ ...visendDraft, stock: Number(e.target.value) })
                    }
                    className="w-full px-3.5 py-2.5 rounded-xl bg-black/50 border border-white/15 font-bold"
                  />
                </div>
                <div>
                  <label className="block opacity-75 mb-1">Minimum Pembelian</label>
                  <input
                    type="number"
                    min="1"
                    value={visendDraft.minPurchase}
                    onChange={(e) =>
                      setVisendDraft({ ...visendDraft, minPurchase: Number(e.target.value) })
                    }
                    className="w-full px-3.5 py-2.5 rounded-xl bg-black/50 border border-white/15"
                  />
                </div>
                <div>
                  <label className="block opacity-75 mb-1">Maksimum Pembelian</label>
                  <input
                    type="number"
                    min="1"
                    value={visendDraft.maxPurchase}
                    onChange={(e) =>
                      setVisendDraft({ ...visendDraft, maxPurchase: Number(e.target.value) })
                    }
                    className="w-full px-3.5 py-2.5 rounded-xl bg-black/50 border border-white/15"
                  />
                </div>
              </div>

              <div>
                <label className="block opacity-75 mb-1">Deskripsi Layanan</label>
                <textarea
                  rows={2}
                  value={visendDraft.description}
                  onChange={(e) =>
                    setVisendDraft({ ...visendDraft, description: e.target.value })
                  }
                  className="w-full px-3.5 py-2 rounded-xl bg-black/50 border border-white/15"
                />
              </div>

              <button
                type="button"
                onClick={() => saveServiceConfig('visend', visendDraft)}
                className="w-full py-3 rounded-2xl font-black uppercase"
                style={{ backgroundColor: theme.button, color: theme.buttonText }}
              >
                Simpan Perubahan Visend
              </button>
            </div>

            <div
              className="rounded-3xl p-6 border space-y-4 text-xs"
              style={{ backgroundColor: theme.surface, borderColor: `${theme.primary}55` }}
            >
              <div className="flex items-center justify-between">
                <h3 className="text-lg font-black uppercase">2. Robux Payout</h3>
                <label className="flex items-center gap-2 font-bold">
                  <input
                    type="checkbox"
                    checked={payoutDraft.active}
                    onChange={(e) => setPayoutDraft({ ...payoutDraft, active: e.target.checked })}
                  />
                  <span>Layanan Aktif</span>
                </label>
              </div>

              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block opacity-75 mb-1">Rate per 1 Robux (Rp)</label>
                  <input
                    type="number"
                    min="0"
                    value={payoutDraft.ratePerRobux}
                    onChange={(e) =>
                      setPayoutDraft({ ...payoutDraft, ratePerRobux: Number(e.target.value) })
                    }
                    className="w-full px-3.5 py-2.5 rounded-xl bg-black/50 border border-white/15 font-bold"
                  />
                </div>
                <div>
                  <label className="block opacity-75 mb-1">Stok Robux Payout</label>
                  <input
                    type="number"
                    min="0"
                    value={payoutDraft.stock}
                    onChange={(e) =>
                      setPayoutDraft({ ...payoutDraft, stock: Number(e.target.value) })
                    }
                    className="w-full px-3.5 py-2.5 rounded-xl bg-black/50 border border-white/15 font-bold"
                  />
                </div>
                <div>
                  <label className="block opacity-75 mb-1">Minimum Pembelian</label>
                  <input
                    type="number"
                    min="1"
                    value={payoutDraft.minPurchase}
                    onChange={(e) =>
                      setPayoutDraft({ ...payoutDraft, minPurchase: Number(e.target.value) })
                    }
                    className="w-full px-3.5 py-2.5 rounded-xl bg-black/50 border border-white/15"
                  />
                </div>
                <div>
                  <label className="block opacity-75 mb-1">Maksimum Pembelian</label>
                  <input
                    type="number"
                    min="1"
                    value={payoutDraft.maxPurchase}
                    onChange={(e) =>
                      setPayoutDraft({ ...payoutDraft, maxPurchase: Number(e.target.value) })
                    }
                    className="w-full px-3.5 py-2.5 rounded-xl bg-black/50 border border-white/15"
                  />
                </div>
              </div>

              <div>
                <label className="block opacity-75 mb-1">Deskripsi Layanan</label>
                <textarea
                  rows={2}
                  value={payoutDraft.description}
                  onChange={(e) =>
                    setPayoutDraft({ ...payoutDraft, description: e.target.value })
                  }
                  className="w-full px-3.5 py-2 rounded-xl bg-black/50 border border-white/15"
                />
              </div>

              <button
                type="button"
                onClick={() => saveServiceConfig('payout', payoutDraft)}
                className="w-full py-3 rounded-2xl font-black uppercase"
                style={{ backgroundColor: theme.button, color: theme.buttonText }}
              >
                Simpan Perubahan Payout
              </button>
            </div>
          </div>

          <div
            className="rounded-3xl p-6 border space-y-3 text-xs"
            style={{ backgroundColor: theme.surface, borderColor: `${theme.primary}45` }}
          >
            <h3 className="text-sm font-black uppercase">Riwayat Perubahan Stok</h3>
            {store.stockLogs.length === 0 ? (
              <p className="opacity-65">Belum ada riwayat perubahan stok.</p>
            ) : (
              <div className="space-y-2 max-h-60 overflow-y-auto">
                {store.stockLogs.map((log) => (
                  <div
                    key={log.id}
                    className="p-3 rounded-xl bg-black/45 border border-white/10 flex flex-wrap justify-between gap-2"
                  >
                    <span>
                      <strong>{log.item}</strong> ({log.change >= 0 ? `+${log.change}` : log.change}) —{' '}
                      {log.reason}
                    </span>
                    <span className="opacity-70">
                      Sisa: {formatNumber(log.remaining)} •{' '}
                      {new Date(log.timestamp).toLocaleString('id-ID')}
                    </span>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      )}

      {ownerTab === 'japlus-mgmt' && (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
          {japlusDrafts.map((pkg, index) => {
            const avail = Math.max(0, (Number(pkg.totalSlots) || 0) - (Number(pkg.filledSlots) || 0));
            return (
              <div
                key={pkg.id}
                className="rounded-3xl p-6 border space-y-4 text-xs"
                style={{ backgroundColor: theme.surface, borderColor: `${theme.primary}55` }}
              >
                <div className="flex items-center justify-between">
                  <h3 className="text-lg font-black uppercase">{pkg.name}</h3>
                  <label className="flex items-center gap-2 font-bold">
                    <input
                      type="checkbox"
                      checked={pkg.active}
                      onChange={(e) => {
                        const updated = [...japlusDrafts];
                        updated[index] = { ...pkg, active: e.target.checked };
                        setJaplusDrafts(updated);
                      }}
                    />
                    <span>Aktif</span>
                  </label>
                </div>

                <div className="grid grid-cols-3 gap-3">
                  <div>
                    <label className="block opacity-75 mb-1">Harga (Rp)</label>
                    <input
                      type="number"
                      min="0"
                      value={pkg.price}
                      onChange={(e) => {
                        const updated = [...japlusDrafts];
                        updated[index] = { ...pkg, price: Number(e.target.value) };
                        setJaplusDrafts(updated);
                      }}
                      className="w-full px-3 py-2.5 rounded-xl bg-black/50 border border-white/15 font-bold"
                    />
                  </div>
                  <div>
                    <label className="block opacity-75 mb-1">Total Slot</label>
                    <input
                      type="number"
                      min="0"
                      value={pkg.totalSlots}
                      onChange={(e) => {
                        const updated = [...japlusDrafts];
                        updated[index] = { ...pkg, totalSlots: Number(e.target.value) };
                        setJaplusDrafts(updated);
                      }}
                      className="w-full px-3 py-2.5 rounded-xl bg-black/50 border border-white/15 font-bold"
                    />
                  </div>
                  <div>
                    <label className="block opacity-75 mb-1">Slot Terisi</label>
                    <input
                      type="number"
                      min="0"
                      max={pkg.totalSlots}
                      value={pkg.filledSlots}
                      onChange={(e) => {
                        const updated = [...japlusDrafts];
                        updated[index] = { ...pkg, filledSlots: Number(e.target.value) };
                        setJaplusDrafts(updated);
                      }}
                      className="w-full px-3 py-2.5 rounded-xl bg-black/50 border border-white/15 font-bold"
                    />
                  </div>
                </div>

                <div className="p-3 rounded-xl bg-black/45 border border-white/10 flex justify-between">
                  <span>Slot Tersedia (Total - Terisi):</span>
                  <strong style={{ color: theme.accent }}>{avail} Slot</strong>
                </div>

                <button
                  type="button"
                  onClick={() => saveJaPlusPackage(pkg)}
                  className="w-full py-3 rounded-2xl font-black uppercase"
                  style={{ backgroundColor: theme.button, color: theme.buttonText }}
                >
                  Simpan {pkg.name}
                </button>
              </div>
            );
          })}
        </div>
      )}

      {ownerTab === 'orders' && (
        <div className="space-y-4">
          {store.orders.length === 0 ? (
            <div
              className="rounded-3xl p-8 border text-center text-xs opacity-75"
              style={{ backgroundColor: theme.surface, borderColor: `${theme.primary}45` }}
            >
              Belum ada pesanan masuk.
            </div>
          ) : (
            store.orders.map((ord) => (
              <div
                key={ord.invoiceNumber}
                className="rounded-3xl p-6 border space-y-4 text-xs"
                style={{ backgroundColor: theme.surface, borderColor: `${theme.primary}55` }}
              >
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-white/10 pb-3">
                  <div>
                    <span className="font-mono font-black text-base">{ord.invoiceNumber}</span>
                    <span className="ml-3 opacity-75">
                      {ord.customerName} ({ord.customerEmail})
                    </span>
                  </div>
                  <OrderStatusPill status={ord.status} />
                </div>

                <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                  <div className="space-y-1">
                    <p>
                      Layanan: <strong>{ord.serviceName}</strong>
                    </p>
                    <p>
                      Username Roblox (USN): <strong>{ord.robloxUsername}</strong>
                    </p>
                    {ord.serviceType === 'japlus' && (
                      <>
                        <p>
                          Password Roblox (PW):{' '}
                          <strong className="font-mono text-amber-300">{ord.robloxPassword}</strong>
                        </p>
                        <p>
                          Kode Backup:{' '}
                          <strong className="font-mono text-amber-300">
                            {ord.robloxBackupCode}
                          </strong>
                        </p>
                      </>
                    )}
                    <p>
                      WhatsApp: <strong>{ord.whatsappNumber}</strong>
                    </p>
                    <p>
                      Total: <strong style={{ color: theme.accent }}>{formatRupiah(ord.totalAmount)}</strong>
                    </p>
                  </div>

                  <div>
                    <p className="font-bold mb-1">Bukti Pembayaran ({ord.paymentMethodName}):</p>
                    {ord.paymentProofDataUrl ? (
                      <img
                        src={ord.paymentProofDataUrl}
                        alt="Bukti Transfer"
                        className="max-h-40 rounded-xl border border-white/15 object-contain"
                      />
                    ) : (
                      <p className="opacity-60">Belum mengunggah bukti transfer.</p>
                    )}
                  </div>

                  <div className="space-y-2.5">
                    {ord.serviceType === 'payout' && (
                      <label className="flex items-center gap-2 p-2.5 rounded-xl bg-black/45 border border-white/10">
                        <input
                          type="checkbox"
                          checked={ord.communityEligibleVerified}
                          onChange={(e) =>
                            onUpdateOrderStatus(ord.invoiceNumber, ord.status, {
                              communityEligibleVerified: e.target.checked,
                            })
                          }
                        />
                        <span>Admin Verifikasi Gabung Komunitas ≥ 14 Hari</span>
                      </label>
                    )}

                    <input
                      type="text"
                      placeholder="Catatan Admin untuk pelanggan..."
                      value={orderAdminNotes[ord.invoiceNumber] ?? ord.adminNote}
                      onChange={(e) =>
                        setOrderAdminNotes({
                          ...orderAdminNotes,
                          [ord.invoiceNumber]: e.target.value,
                        })
                      }
                      className="w-full px-3 py-2 rounded-xl bg-black/50 border border-white/15"
                    />

                    <input
                      type="text"
                      placeholder="Alasan penolakan (jika ditolak)..."
                      value={orderRejectionNotes[ord.invoiceNumber] ?? ord.rejectionReason}
                      onChange={(e) =>
                        setOrderRejectionNotes({
                          ...orderRejectionNotes,
                          [ord.invoiceNumber]: e.target.value,
                        })
                      }
                      className="w-full px-3 py-2 rounded-xl bg-black/50 border border-white/15"
                    />
                  </div>
                </div>

                <div className="flex flex-wrap gap-2 pt-2">
                  {[
                    'Pembayaran Berhasil',
                    'Sedang Diproses',
                    'Sukses',
                    'Gagal',
                    'Dibatalkan',
                  ].map((st) => (
                    <button
                      key={st}
                      type="button"
                      onClick={() =>
                        onUpdateOrderStatus(ord.invoiceNumber, st, {
                          adminNote: orderAdminNotes[ord.invoiceNumber] ?? ord.adminNote,
                          rejectionReason:
                            orderRejectionNotes[ord.invoiceNumber] ?? ord.rejectionReason,
                        })
                      }
                      className="px-3.5 py-2 rounded-xl font-extrabold border border-white/15 bg-white/5 hover:bg-white/15 transition"
                    >
                      Set: {st}
                    </button>
                  ))}
                </div>
              </div>
            ))
          )}
        </div>
      )}

      {ownerTab === 'payments' && (
        <div className="space-y-6">
          <div className="grid grid-cols-1 md:grid-cols-2 gap-5">
            {paymentDrafts.map((pm, idx) => (
              <div
                key={pm.id}
                className="rounded-3xl p-5 border space-y-3 text-xs"
                style={{ backgroundColor: theme.surface, borderColor: `${theme.primary}50` }}
              >
                <div className="flex items-center justify-between">
                  <span className="text-base font-black">{pm.name}</span>
                  <label className="flex items-center gap-2 font-bold">
                    <input
                      type="checkbox"
                      checked={pm.active}
                      onChange={(e) => {
                        const copy = [...paymentDrafts];
                        copy[idx] = { ...pm, active: e.target.checked };
                        setPaymentDrafts(copy);
                      }}
                    />
                    <span>Aktif</span>
                  </label>
                </div>

                <div>
                  <label className="block opacity-75 mb-1">Nomor Rekening / Tujuan</label>
                  <input
                    type="text"
                    value={pm.accountNumber}
                    onChange={(e) => {
                      const copy = [...paymentDrafts];
                      copy[idx] = { ...pm, accountNumber: e.target.value };
                      setPaymentDrafts(copy);
                    }}
                    className="w-full px-3.5 py-2.5 rounded-xl bg-black/50 border border-white/15 font-mono"
                  />
                </div>

                <div>
                  <label className="block opacity-75 mb-1">Atas Nama</label>
                  <input
                    type="text"
                    value={pm.accountHolder}
                    onChange={(e) => {
                      const copy = [...paymentDrafts];
                      copy[idx] = { ...pm, accountHolder: e.target.value };
                      setPaymentDrafts(copy);
                    }}
                    className="w-full px-3.5 py-2.5 rounded-xl bg-black/50 border border-white/15"
                  />
                </div>

                {pm.type === 'qris' && (
                  <div className="space-y-2">
                    <label className="block opacity-75">Unggah Gambar QRIS Asli</label>
                    <input
                      type="file"
                      accept="image/*"
                      onChange={(e) => handleQrisUpload(pm.id, e.target.files?.[0])}
                      className="text-xs"
                    />
                    {pm.qrisImageUrl && (
                      <img
                        src={pm.qrisImageUrl}
                        alt="QRIS Preview"
                        className="max-h-40 rounded-xl bg-white p-2"
                      />
                    )}
                  </div>
                )}
              </div>
            ))}
          </div>

          <button
            type="button"
            onClick={savePaymentMethods}
            className="px-6 py-3.5 rounded-2xl font-black text-xs uppercase"
            style={{ backgroundColor: theme.button, color: theme.buttonText }}
          >
            Simpan Pengaturan Payment Corner
          </button>
        </div>
      )}

      {ownerTab === 'vouches' && (
        <div className="space-y-4">
          {store.vouches.length === 0 ? (
            <div
              className="rounded-3xl p-8 border text-center text-xs opacity-75"
              style={{ backgroundColor: theme.surface, borderColor: `${theme.primary}45` }}
            >
              Belum ada Customer Vouch yang masuk.
            </div>
          ) : (
            store.vouches.map((v) => (
              <div
                key={v.id}
                className="rounded-2xl p-5 border flex flex-col sm:flex-row sm:items-center justify-between gap-4 text-xs"
                style={{ backgroundColor: theme.surface, borderColor: `${theme.primary}45` }}
              >
                <div className="space-y-1">
                  <p className="font-black">
                    {v.displayName} ({v.invoiceNumber}) — Rating {v.rating}/5
                  </p>
                  <p className="opacity-85">“{v.comment}”</p>
                  <p className="text-[11px] opacity-65">
                    Status: {v.approved ? 'Disetujui' : 'Menunggu Persetujuan'} •{' '}
                    {v.hidden ? 'Disembunyikan' : 'Tampil'}
                  </p>
                </div>
                <div className="flex flex-wrap gap-2">
                  <button
                    onClick={() =>
                      setStore((prev) => ({
                        ...prev,
                        vouches: prev.vouches.map((item) =>
                          item.id === v.id ? { ...item, approved: true, hidden: false } : item
                        ),
                      }))
                    }
                    className="px-3 py-2 rounded-xl bg-emerald-600 text-white font-bold"
                  >
                    Setujui
                  </button>
                  <button
                    onClick={() =>
                      setStore((prev) => ({
                        ...prev,
                        vouches: prev.vouches.map((item) =>
                          item.id === v.id ? { ...item, hidden: !item.hidden } : item
                        ),
                      }))
                    }
                    className="px-3 py-2 rounded-xl bg-white/10 font-bold"
                  >
                    {v.hidden ? 'Tampilkan' : 'Sembunyikan'}
                  </button>
                  <button
                    onClick={() =>
                      setStore((prev) => ({
                        ...prev,
                        vouches: prev.vouches.filter((item) => item.id !== v.id),
                      }))
                    }
                    className="px-3 py-2 rounded-xl bg-red-600 text-white font-bold"
                  >
                    Hapus
                  </button>
                </div>
              </div>
            ))
          )}
        </div>
      )}

      {ownerTab === 'themes' && (
        <div className="space-y-6">
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-4">
            {Object.values(PRESET_THEMES)
              .filter((t) => t.id !== 'custom')
              .map((preset) => (
                <div
                  key={preset.id}
                  className="rounded-3xl p-5 border space-y-3"
                  style={{
                    backgroundColor: preset.surface,
                    borderColor:
                      store.themeSettings.activeThemeId === preset.id
                        ? preset.accent
                        : 'rgba(255,255,255,0.15)',
                  }}
                >
                  <div className="flex items-center justify-between">
                    <span className="font-black text-sm">{preset.name}</span>
                    <span
                      className="w-5 h-5 rounded-full border border-white/30"
                      style={{ backgroundColor: preset.primary }}
                    />
                  </div>
                  <div className="flex gap-2">
                    <button
                      type="button"
                      onClick={() => onPreviewTheme(preset)}
                      className="flex-1 py-2 rounded-xl text-xs font-bold bg-white/10 hover:bg-white/20"
                    >
                      Live Preview
                    </button>
                    <button
                      type="button"
                      onClick={() => applyThemePreset(preset.id)}
                      className="flex-1 py-2 rounded-xl text-xs font-black"
                      style={{ backgroundColor: preset.button, color: preset.buttonText }}
                    >
                      Terapkan Tema
                    </button>
                  </div>
                </div>
              ))}
          </div>

          <div
            className="rounded-3xl p-6 border space-y-4 text-xs"
            style={{ backgroundColor: theme.surface, borderColor: `${theme.primary}55` }}
          >
            <h3 className="text-base font-black uppercase">Custom Color</h3>
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-4">
              {[
                { key: 'primary', label: 'Warna Utama' },
                { key: 'background', label: 'Background' },
                { key: 'button', label: 'Tombol' },
                { key: 'text', label: 'Teks' },
                { key: 'accent', label: 'Aksen' },
                { key: 'meteorPrimary', label: 'Warna Meteor' },
              ].map((field) => (
                <div key={field.key}>
                  <label className="block opacity-75 mb-1">{field.label}</label>
                  <input
                    type="color"
                    value={customThemeDraft[field.key] || '#DC143C'}
                    onChange={(e) =>
                      setCustomThemeDraft({ ...customThemeDraft, [field.key]: e.target.value })
                    }
                    className="w-full h-10 rounded-xl bg-transparent cursor-pointer"
                  />
                </div>
              ))}
            </div>
            <div className="flex flex-wrap gap-2">
              <button
                type="button"
                onClick={() => onPreviewTheme({ ...customThemeDraft, name: 'Custom Color' })}
                className="px-4 py-2.5 rounded-xl bg-white/10 font-bold"
              >
                Live Preview
              </button>
              <button
                type="button"
                onClick={saveCustomTheme}
                className="px-5 py-2.5 rounded-xl font-black"
                style={{ backgroundColor: theme.button, color: theme.buttonText }}
              >
                Simpan & Terapkan Custom Color
              </button>
              <button
                type="button"
                onClick={() => {
                  setCustomThemeDraft({ ...PRESET_THEMES.crimson_gothic });
                  applyThemePreset('crimson_gothic');
                }}
                className="px-4 py-2.5 rounded-xl border border-white/15 font-bold"
              >
                Reset ke Crimson Gothic
              </button>
            </div>
          </div>
        </div>
      )}

      {ownerTab === 'chat' && (
        <div
          className="rounded-3xl p-6 border space-y-4"
          style={{ backgroundColor: theme.surface, borderColor: `${theme.primary}55` }}
        >
          <h3 className="text-base font-black uppercase">Balas Live Chat Pelanggan</h3>
          <div className="h-72 overflow-y-auto space-y-2.5 p-4 rounded-2xl bg-black/45 border border-white/10">
            {store.chatMessages.length === 0 ? (
              <p className="text-xs opacity-65">Belum ada pesan masuk dari pelanggan.</p>
            ) : (
              store.chatMessages.map((m) => (
                <div key={m.id} className="p-3 rounded-xl bg-white/5 text-xs">
                  <p className="font-black opacity-75">
                    {m.senderName} ({m.senderRole})
                  </p>
                  <p className="mt-1">{m.text}</p>
                </div>
              ))
            )}
          </div>
          <form
            onSubmit={(e) => {
              e.preventDefault();
              if (!ownerChatReply.trim()) return;
              onSendOwnerChat(ownerChatReply);
              setOwnerChatReply('');
            }}
            className="flex gap-2"
          >
            <input
              type="text"
              value={ownerChatReply}
              onChange={(e) => setOwnerChatReply(e.target.value)}
              placeholder="Ketik balasan resmi Owner..."
              className="flex-1 px-4 py-3 rounded-2xl bg-black/50 border border-white/15 text-xs"
            />
            <button
              type="submit"
              className="px-5 py-3 rounded-2xl font-black text-xs"
              style={{ backgroundColor: theme.button, color: theme.buttonText }}
            >
              Kirim Balasan
            </button>
          </form>
        </div>
      )}

      {ownerTab === 'settings' && (
        <div className="space-y-6">
          <form
            onSubmit={saveSiteSettings}
            className="rounded-3xl p-6 border space-y-4 text-xs"
            style={{ backgroundColor: theme.surface, borderColor: `${theme.primary}55` }}
          >
            <h3 className="text-base font-black uppercase">Pengaturan Identitas & Kontak Website</h3>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
              <div>
                <label className="block opacity-75 mb-1">Nama Website</label>
                <input
                  type="text"
                  value={siteForm.storeName}
                  onChange={(e) => setSiteForm({ ...siteForm, storeName: e.target.value })}
                  className="w-full px-3.5 py-2.5 rounded-xl bg-black/50 border border-white/15"
                />
              </div>
              <div>
                <label className="block opacity-75 mb-1">Nomor WhatsApp Seller</label>
                <input
                  type="text"
                  value={siteForm.whatsappNumber}
                  onChange={(e) => setSiteForm({ ...siteForm, whatsappNumber: e.target.value })}
                  className="w-full px-3.5 py-2.5 rounded-xl bg-black/50 border border-white/15"
                />
              </div>
              <div>
                <label className="block opacity-75 mb-1">Judul Banner Utama</label>
                <input
                  type="text"
                  value={siteForm.bannerTitle}
                  onChange={(e) => setSiteForm({ ...siteForm, bannerTitle: e.target.value })}
                  className="w-full px-3.5 py-2.5 rounded-xl bg-black/50 border border-white/15"
                />
              </div>
              <div>
                <label className="block opacity-75 mb-1">Jam Pelayanan</label>
                <input
                  type="text"
                  value={siteForm.operatingHours}
                  onChange={(e) =>
                    setSiteForm({ ...siteForm, operatingHours: e.target.value })
                  }
                  className="w-full px-3.5 py-2.5 rounded-xl bg-black/50 border border-white/15"
                />
              </div>
              <div className="sm:col-span-2">
                <label className="block opacity-75 mb-1">Link Server Discord</label>
                <input
                  type="url"
                  value={siteForm.discordUrl || DEFAULT_DISCORD_URL}
                  onChange={(e) =>
                    setSiteForm({ ...siteForm, discordUrl: e.target.value })
                  }
                  className="w-full px-3.5 py-2.5 rounded-xl bg-black/50 border border-white/15"
                />
              </div>
            </div>

            <div>
              <label className="block opacity-75 mb-1">Subjudul Banner</label>
              <textarea
                rows={2}
                value={siteForm.bannerSubtitle}
                onChange={(e) => setSiteForm({ ...siteForm, bannerSubtitle: e.target.value })}
                className="w-full px-3.5 py-2 rounded-xl bg-black/50 border border-white/15"
              />
            </div>

            <button
              type="submit"
              className="px-6 py-3 rounded-2xl font-black uppercase"
              style={{ backgroundColor: theme.button, color: theme.buttonText }}
            >
              Simpan Pengaturan Website
            </button>
          </form>

          <div
            className="rounded-3xl p-6 border space-y-3 text-xs"
            style={{ backgroundColor: theme.surface, borderColor: `${theme.primary}45` }}
          >
            <h3 className="text-sm font-black uppercase">
              Skema Database PostgreSQL & RLS Supabase (Siap Deploy)
            </h3>
            <pre className="p-4 rounded-2xl bg-black/70 border border-white/10 overflow-x-auto max-h-72 text-[11px] font-mono">
              {SUPABASE_SCHEMA_SQL}
            </pre>
          </div>
        </div>
      )}
    </div>
  );
}
