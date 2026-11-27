import { useCallback, useEffect, useMemo, useState, type FormEvent } from 'react';
import {
  APILoadingStatus,
  APIProvider,
  AdvancedMarker,
  ColorScheme,
  InfoWindow,
  Map as GoogleMap,
  Pin,
  useAdvancedMarkerRef,
  useApiLoadingStatus,
  useMap,
  useMapsLibrary,
} from '@vis.gl/react-google-maps';
import {
  AlertTriangle,
  Globe2,
  Lock,
  MapPin,
  Plus,
  Search,
  ShieldCheck,
  Trash2,
  X,
} from 'lucide-react';
import type {
  CybercrimeHotspot,
  CybercrimeRiskLevel,
  LanguageCode,
} from '../types/scam';
import { getUiCopy } from '../data/i18n';

interface ThreatMapViewProps {
  language: LanguageCode;
  isOwner: boolean;
  hotspots: CybercrimeHotspot[];
  onSaveHotspot: (hotspot: {
    id?: string;
    city: string;
    country: string;
    region: string;
    lat?: number;
    lng?: number;
    riskLevel: CybercrimeRiskLevel;
    riskScore: number;
    primaryScamTypes: string[];
    reportedIncidents: number;
    summary: string;
    safetyAdvice: string;
  }) => Promise<{ ok: boolean; error?: string }>;
  onDeleteHotspot: (id: string) => Promise<{ ok: boolean; error?: string }>;
  onOpenOwnerConsole: () => void;
}

const RISK_STYLE: Record<
  CybercrimeRiskLevel,
  { pinBg: string; pinBorder: string; pinGlyph: string; badgeClass: string; textClass: string }
> = {
  Critical: {
    pinBg: '#e11d48',
    pinBorder: '#fecdd3',
    pinGlyph: '#ffffff',
    badgeClass: 'bg-rose-500/25 text-rose-100 border-rose-400/50',
    textClass: 'text-rose-300',
  },
  'High Risk': {
    pinBg: '#ea580c',
    pinBorder: '#fed7aa',
    pinGlyph: '#ffffff',
    badgeClass: 'bg-orange-500/25 text-orange-100 border-orange-400/50',
    textClass: 'text-orange-300',
  },
  Elevated: {
    pinBg: '#d97706',
    pinBorder: '#fde68a',
    pinGlyph: '#ffffff',
    badgeClass: 'bg-amber-500/25 text-amber-100 border-amber-400/50',
    textClass: 'text-amber-300',
  },
  Moderate: {
    pinBg: '#059669',
    pinBorder: '#a7f3d0',
    pinGlyph: '#ffffff',
    badgeClass: 'bg-emerald-500/25 text-emerald-100 border-emerald-400/50',
    textClass: 'text-emerald-300',
  },
};

interface HotspotMarkerProps {
  hotspot: CybercrimeHotspot;
  isSelected: boolean;
  onSelect: (hotspot: CybercrimeHotspot) => void;
  onCloseInfo: () => void;
}

function HotspotMarker({ hotspot, isSelected, onSelect, onCloseInfo }: HotspotMarkerProps) {
  const [markerRef, marker] = useAdvancedMarkerRef();
  const palette = RISK_STYLE[hotspot.riskLevel];

  return (
    <>
      <AdvancedMarker
        ref={markerRef}
        position={{ lat: hotspot.lat, lng: hotspot.lng }}
        title={`${hotspot.city}, ${hotspot.country} (${hotspot.riskLevel})`}
        onClick={() => onSelect(hotspot)}
      >
        <Pin
          background={palette.pinBg}
          borderColor={palette.pinBorder}
          glyphColor={palette.pinGlyph}
          glyphText={String(hotspot.riskScore)}
          scale={isSelected ? 1.25 : 1.0}
        />
      </AdvancedMarker>

      {isSelected && marker && (
        <InfoWindow anchor={marker} onCloseClick={onCloseInfo} maxWidth={260}>
          <div className="text-slate-900 p-1 space-y-1.5">
            <div className="flex items-center justify-between gap-2">
              <strong className="text-sm font-bold">
                {hotspot.city}, {hotspot.country}
              </strong>
              <span className="text-xs font-mono font-bold px-1.5 py-0.5 rounded bg-slate-900 text-white">
                {hotspot.riskScore}/100
              </span>
            </div>
            <p className="text-xs font-semibold text-rose-700">{hotspot.riskLevel}</p>
            <p className="text-xs text-slate-700 leading-snug">{hotspot.summary}</p>
            <p className="text-[11px] font-medium text-slate-600">
              Top scams: {hotspot.primaryScamTypes.slice(0, 2).join(', ')}
            </p>
          </div>
        </InfoWindow>
      )}
    </>
  );
}

function MapCameraController({
  targetLocation,
  zoom,
}: {
  targetLocation: { lat: number; lng: number } | null;
  zoom: number;
}) {
  const map = useMap();

  useEffect(() => {
    if (map && targetLocation) {
      map.panTo(targetLocation);
      map.setZoom(zoom);
    }
  }, [map, targetLocation, zoom]);

  return null;
}

function PlacesLocatorBridge({
  pendingQuery,
  onResolved,
  onHandled,
}: {
  pendingQuery: { id: number; query: string } | null;
  onResolved: (res: {
    formattedAddress: string;
    city?: string;
    country?: string;
    lat: number;
    lng: number;
  }) => void;
  onHandled: (errorMsg?: string) => void;
}) {
  const placesLib = useMapsLibrary('places');

  useEffect(() => {
    if (!pendingQuery) return;
    let active = true;

    const runLookup = async () => {
      try {
        if (placesLib?.Place?.searchByText) {
          const { places } = await placesLib.Place.searchByText({
            textQuery: pendingQuery.query,
            fields: ['displayName', 'location', 'formattedAddress', 'addressComponents'],
            maxResultCount: 1,
          });
          const first = places?.[0];
          if (active && first?.location) {
            const comps = (first.addressComponents ?? []) as Array<{
              types?: string[];
              longText?: string | null;
            }>;
            const countryComp = comps.find((c) => c.types?.includes('country'));
            const cityComp =
              comps.find((c) => c.types?.includes('locality')) ||
              comps.find((c) => c.types?.includes('administrative_area_level_1'));
            onResolved({
              formattedAddress: first.formattedAddress || first.displayName || pendingQuery.query,
              city: cityComp?.longText || first.displayName || pendingQuery.query,
              country: countryComp?.longText || '',
              lat: first.location.lat(),
              lng: first.location.lng(),
            });
            onHandled();
            return;
          }
        }
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        if (msg.includes('OVER_QUERY_LIMIT') || msg.includes('RESOURCE_EXHAUSTED')) {
          window.dispatchEvent(new CustomEvent('gmp-quota-exceeded'));
        }
      }

      // Server proxy fallback
      try {
        const res = await fetch(`/api/map/geocode?address=${encodeURIComponent(pendingQuery.query)}`);
        const data = (await res.json()) as {
          formattedAddress?: string;
          city?: string;
          country?: string;
          lat?: number;
          lng?: number;
          quotaExceeded?: boolean;
          error?: string;
        };
        if (!active) return;
        if (res.status === 429 || data.quotaExceeded) {
          window.dispatchEvent(new CustomEvent('gmp-quota-exceeded'));
          onHandled(data.error || 'Google Maps quota limit reached.');
          return;
        }
        if (res.ok && typeof data.lat === 'number' && typeof data.lng === 'number') {
          onResolved({
            formattedAddress: data.formattedAddress || pendingQuery.query,
            city: data.city,
            country: data.country,
            lat: data.lat,
            lng: data.lng,
          });
          onHandled();
          return;
        }
        onHandled(data.error || `Could not locate "${pendingQuery.query}".`);
      } catch {
        if (active) onHandled('Unable to locate place on map right now.');
      }
    };

    void runLookup();
    return () => {
      active = false;
    };
  }, [pendingQuery, placesLib, onResolved, onHandled]);

  return null;
}

function MapLoadingWatcher() {
  const status = useApiLoadingStatus();

  useEffect(() => {
    if (status === APILoadingStatus.AUTH_FAILURE || status === APILoadingStatus.FAILED) {
      window.dispatchEvent(new CustomEvent('gmp-quota-exceeded'));
    }
  }, [status]);

  if (status === APILoadingStatus.FAILED || status === APILoadingStatus.AUTH_FAILURE) {
    return (
      <div className="absolute inset-x-4 bottom-4 z-10 rounded-xl border border-amber-500/40 bg-[#0A1124]/95 px-4 py-3 text-xs text-amber-200">
        Unable to load interactive Google Map tiles right now. You can still browse all monitored countries and cities in the threat directory below.
      </div>
    );
  }

  return null;
}

export function ThreatMapView({
  language,
  isOwner,
  hotspots,
  onSaveHotspot,
  onDeleteHotspot,
  onOpenOwnerConsole,
}: ThreatMapViewProps) {
  const copy = getUiCopy(language);

  const [mapsApiKey, setMapsApiKey] = useState<string>(
    () => (import.meta.env.VITE_GOOGLE_MAPS_API_KEY as string | undefined) || ''
  );
  const [keyLoading, setKeyLoading] = useState<boolean>(!mapsApiKey);

  const [searchQuery, setSearchQuery] = useState('');
  const [countryFilter, setCountryFilter] = useState('ALL');
  const [riskFilter, setRiskFilter] = useState<'ALL' | CybercrimeRiskLevel>('ALL');
  const [selectedHotspot, setSelectedHotspot] = useState<CybercrimeHotspot | null>(
    () => hotspots[0] ?? null
  );
  const [infoOpen, setInfoOpen] = useState(false);

  const [cameraTarget, setCameraTarget] = useState<{ lat: number; lng: number } | null>(null);
  const [cameraZoom, setCameraZoom] = useState<number>(2.3);
  const [geocoding, setGeocoding] = useState(false);
  const [geocodeMessage, setGeocodeMessage] = useState<string | null>(null);
  const [pendingLookup, setPendingLookup] = useState<{ id: number; query: string } | null>(null);

  // Owner add/edit form
  const [showAddForm, setShowAddForm] = useState(false);
  const [formCity, setFormCity] = useState('');
  const [formCountry, setFormCountry] = useState('');
  const [formLat, setFormLat] = useState<number | undefined>(undefined);
  const [formLng, setFormLng] = useState<number | undefined>(undefined);
  const [formRegion, setFormRegion] = useState('Global');
  const [formRiskLevel, setFormRiskLevel] = useState<CybercrimeRiskLevel>('High Risk');
  const [formRiskScore, setFormRiskScore] = useState(76);
  const [formScamTypes, setFormScamTypes] = useState('Phishing SMS, UPI / Wire Impersonation');
  const [formIncidents, setFormIncidents] = useState(450);
  const [formSummary, setFormSummary] = useState('');
  const [formAdvice, setFormAdvice] = useState('');
  const [formSaving, setFormSaving] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);

  useEffect(() => {
    if (mapsApiKey) {
      setKeyLoading(false);
      return;
    }
    let active = true;
    fetch('/api/map/config')
      .then((res) => (res.ok ? res.json() : { apiKey: '' }))
      .then((data: { apiKey?: string }) => {
        if (active && data.apiKey) {
          setMapsApiKey(data.apiKey);
        }
      })
      .catch(() => {
        // ignore
      })
      .finally(() => {
        if (active) setKeyLoading(false);
      });
    return () => {
      active = false;
    };
  }, [mapsApiKey]);

  const countries = useMemo(() => {
    const unique = Array.from(new Set(hotspots.map((h) => h.country))).sort();
    return unique;
  }, [hotspots]);

  const filteredHotspots = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return hotspots.filter((h) => {
      if (countryFilter !== 'ALL' && h.country !== countryFilter) return false;
      if (riskFilter !== 'ALL' && h.riskLevel !== riskFilter) return false;
      if (!q) return true;
      return (
        h.city.toLowerCase().includes(q) ||
        h.country.toLowerCase().includes(q) ||
        h.region.toLowerCase().includes(q) ||
        h.primaryScamTypes.some((s) => s.toLowerCase().includes(q))
      );
    });
  }, [hotspots, countryFilter, riskFilter, searchQuery]);

  const handleSelectHotspot = useCallback((spot: CybercrimeHotspot) => {
    setSelectedHotspot(spot);
    setInfoOpen(true);
    setCameraTarget({ lat: spot.lat, lng: spot.lng });
    setCameraZoom(6);
  }, []);

  const handleLocationResolved = useCallback(
    (res: {
      formattedAddress: string;
      city?: string;
      country?: string;
      lat: number;
      lng: number;
    }) => {
      setCameraTarget({ lat: res.lat, lng: res.lng });
      setCameraZoom(7);
      setGeocodeMessage(`Centered map on ${res.formattedAddress}.`);
      if (isOwner) {
        if (res.city) setFormCity(res.city);
        if (res.country) setFormCountry(res.country);
        setFormLat(res.lat);
        setFormLng(res.lng);
      }
    },
    [isOwner]
  );

  const handleLookupDone = useCallback((err?: string) => {
    setGeocoding(false);
    setPendingLookup(null);
    if (err) setGeocodeMessage(err);
  }, []);

  const handleLocateAddress = (e: FormEvent) => {
    e.preventDefault();
    const q = searchQuery.trim();
    if (!q) return;

    // First check if a monitored hotspot matches directly
    const localMatch = hotspots.find(
      (h) =>
        h.city.toLowerCase() === q.toLowerCase() ||
        `${h.city}, ${h.country}`.toLowerCase() === q.toLowerCase()
    );
    if (localMatch) {
      handleSelectHotspot(localMatch);
      setGeocodeMessage(`Centered on monitored hotspot: ${localMatch.city}, ${localMatch.country}.`);
      return;
    }

    setGeocoding(true);
    setGeocodeMessage(null);
    setPendingLookup({ id: Date.now(), query: q });
  };

  const handleOwnerCreateHotspot = async (e: FormEvent) => {
    e.preventDefault();
    if (!isOwner) return;
    setFormSaving(true);
    setFormError(null);
    const res = await onSaveHotspot({
      city: formCity.trim(),
      country: formCountry.trim(),
      region: formRegion.trim() || 'Global',
      ...(typeof formLat === 'number' && typeof formLng === 'number'
        ? { lat: formLat, lng: formLng }
        : {}),
      riskLevel: formRiskLevel,
      riskScore: formRiskScore,
      primaryScamTypes: formScamTypes
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean),
      reportedIncidents: formIncidents,
      summary: formSummary.trim(),
      safetyAdvice: formAdvice.trim(),
    });
    setFormSaving(false);
    if (res.ok) {
      setShowAddForm(false);
      setFormCity('');
      setFormCountry('');
      setFormLat(undefined);
      setFormLng(undefined);
      setFormSummary('');
      setFormAdvice('');
    } else {
      setFormError(res.error || 'Unable to save cybercrime hotspot.');
    }
  };

  const criticalCount = hotspots.filter((h) => h.riskLevel === 'Critical').length;
  const highCount = hotspots.filter((h) => h.riskLevel === 'High Risk').length;

  return (
    <div className="space-y-6">
      {/* Header & Summary Stats */}
      <section className="rounded-2xl border border-slate-800/80 bg-[#0A1124]/75 cyber-glass-panel p-6 sm:p-8 space-y-4">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
          <div className="space-y-1.5">
            <div className="inline-flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-cyan-300">
              <Globe2 className="w-4 h-4" aria-hidden="true" />
              <span>Interactive Global Threat Intelligence</span>
            </div>
            <h1 className="font-display text-2xl sm:text-3xl font-bold text-slate-50">
              {copy.mapTitle}
            </h1>
            <p className="text-sm text-slate-300 max-w-2xl leading-relaxed">
              {copy.mapSubtitle}
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-3 shrink-0">
            <div className="rounded-xl border border-rose-500/35 bg-rose-950/35 px-3.5 py-2 text-xs">
              <p className="text-rose-200/80">Critical Cities</p>
              <p className="font-mono text-base font-bold text-rose-200 tabular-nums">
                {criticalCount}
              </p>
            </div>
            <div className="rounded-xl border border-orange-500/35 bg-orange-950/35 px-3.5 py-2 text-xs">
              <p className="text-orange-200/80">High Risk Cities</p>
              <p className="font-mono text-base font-bold text-orange-200 tabular-nums">
                {highCount}
              </p>
            </div>
            <div className="rounded-xl border border-slate-700 bg-[#050A17]/80 px-3.5 py-2 text-xs">
              <p className="text-slate-400">Countries</p>
              <p className="font-mono text-base font-bold text-cyan-300 tabular-nums">
                {countries.length}
              </p>
            </div>
          </div>
        </div>

        {/* Search & Filter Toolbar */}
        <div className="pt-2 flex flex-col md:flex-row gap-3">
          <form onSubmit={handleLocateAddress} className="flex-1 flex gap-2">
            <div className="relative flex-1">
              <Search
                className="w-4 h-4 text-slate-400 absolute left-3.5 top-1/2 -translate-y-1/2"
                aria-hidden="true"
              />
              <input
                type="text"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder={copy.mapSearchPlaceholder}
                className="w-full rounded-xl border border-slate-700/80 bg-[#050A17]/90 pl-10 pr-3.5 py-2.5 text-sm text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-cyan-400"
              />
            </div>
            <button
              type="submit"
              disabled={geocoding || !searchQuery.trim()}
              className="px-4 py-2.5 rounded-xl bg-cyan-600/90 hover:bg-cyan-500 disabled:opacity-50 text-xs sm:text-sm font-semibold text-white whitespace-nowrap cursor-pointer"
            >
              {geocoding ? 'Locating...' : copy.mapLocateBtn}
            </button>
          </form>

          <select
            aria-label="Filter by country"
            value={countryFilter}
            onChange={(e) => {
              const next = e.target.value;
              setCountryFilter(next);
              const firstMatch = hotspots.find((h) => next === 'ALL' || h.country === next);
              if (firstMatch) {
                setCameraTarget({ lat: firstMatch.lat, lng: firstMatch.lng });
                setCameraZoom(next === 'ALL' ? 2.2 : 5);
                setSelectedHotspot(firstMatch);
              }
            }}
            className="rounded-xl border border-slate-700/80 bg-[#050A17]/90 px-3.5 py-2.5 text-sm text-slate-100 focus:outline-none focus:border-cyan-400"
          >
            <option value="ALL">{copy.mapAllCountries}</option>
            {countries.map((c) => (
              <option key={c} value={c}>
                {c}
              </option>
            ))}
          </select>

          <select
            aria-label="Filter by risk level"
            value={riskFilter}
            onChange={(e) => setRiskFilter(e.target.value as 'ALL' | CybercrimeRiskLevel)}
            className="rounded-xl border border-slate-700/80 bg-[#050A17]/90 px-3.5 py-2.5 text-sm text-slate-100 focus:outline-none focus:border-cyan-400"
          >
            <option value="ALL">{copy.mapAllRisks}</option>
            <option value="Critical">Critical (80+)</option>
            <option value="High Risk">High Risk (65–79)</option>
            <option value="Elevated">Elevated (45–64)</option>
            <option value="Moderate">Moderate (&lt;45)</option>
          </select>

          {isOwner ? (
            <button
              type="button"
              onClick={() => setShowAddForm((s) => !s)}
              className="inline-flex items-center justify-center gap-1.5 px-4 py-2.5 rounded-xl bg-gradient-to-r from-blue-600 to-cyan-600 hover:from-blue-500 hover:to-cyan-500 text-xs sm:text-sm font-semibold text-white whitespace-nowrap cursor-pointer"
            >
              <Plus className="w-4 h-4" aria-hidden="true" />
              <span>{copy.mapAddHotspotBtn}</span>
            </button>
          ) : (
            <button
              type="button"
              onClick={onOpenOwnerConsole}
              className="inline-flex items-center justify-center gap-1.5 px-3.5 py-2.5 rounded-xl border border-slate-700 bg-black/30 hover:bg-slate-800 text-xs font-medium text-slate-300 whitespace-nowrap cursor-pointer"
            >
              <Lock className="w-3.5 h-3.5 text-amber-300" aria-hidden="true" />
              <span>Owner Edit Only</span>
            </button>
          )}
        </div>

        {geocodeMessage && <p className="text-xs text-cyan-300">{geocodeMessage}</p>}
      </section>

      {/* Owner Add City/Country Hotspot Panel */}
      {isOwner && showAddForm && (
        <section className="rounded-2xl border border-cyan-500/40 bg-[#0A1124]/90 cyber-glass-panel p-6 space-y-4">
          <div className="flex items-center justify-between">
            <h2 className="font-display text-lg font-bold text-slate-50">
              Add New Cybercrime Hotspot (Owner: kkchavii@gmail.com)
            </h2>
            <button
              type="button"
              onClick={() => setShowAddForm(false)}
              className="p-1.5 rounded-lg border border-slate-700 text-slate-400 hover:text-white cursor-pointer"
            >
              <X className="w-4 h-4" />
            </button>
          </div>
          <form onSubmit={handleOwnerCreateHotspot} className="grid grid-cols-1 md:grid-cols-3 gap-4">
            <input
              type="text"
              required
              value={formCity}
              onChange={(e) => setFormCity(e.target.value)}
              placeholder="City (e.g., Lagos, Delhi)"
              className="rounded-xl border border-slate-700 bg-[#050A17] px-3.5 py-2.5 text-sm text-slate-100"
            />
            <input
              type="text"
              required
              value={formCountry}
              onChange={(e) => setFormCountry(e.target.value)}
              placeholder="Country (e.g., Nigeria, India)"
              className="rounded-xl border border-slate-700 bg-[#050A17] px-3.5 py-2.5 text-sm text-slate-100"
            />
            <input
              type="text"
              value={formRegion}
              onChange={(e) => setFormRegion(e.target.value)}
              placeholder="Region (e.g., South Asia, Europe)"
              className="rounded-xl border border-slate-700 bg-[#050A17] px-3.5 py-2.5 text-sm text-slate-100"
            />
            <select
              value={formRiskLevel}
              onChange={(e) => setFormRiskLevel(e.target.value as CybercrimeRiskLevel)}
              className="rounded-xl border border-slate-700 bg-[#050A17] px-3.5 py-2.5 text-sm text-slate-100"
            >
              <option value="Critical">Critical</option>
              <option value="High Risk">High Risk</option>
              <option value="Elevated">Elevated</option>
              <option value="Moderate">Moderate</option>
            </select>
            <input
              type="number"
              min={1}
              max={100}
              value={formRiskScore}
              onChange={(e) => setFormRiskScore(Number(e.target.value))}
              placeholder="Risk Score (0-100)"
              className="rounded-xl border border-slate-700 bg-[#050A17] px-3.5 py-2.5 text-sm font-mono text-slate-100"
            />
            <input
              type="number"
              min={0}
              value={formIncidents}
              onChange={(e) => setFormIncidents(Number(e.target.value))}
              placeholder="Reported Incidents"
              className="rounded-xl border border-slate-700 bg-[#050A17] px-3.5 py-2.5 text-sm font-mono text-slate-100"
            />
            <input
              type="text"
              value={formScamTypes}
              onChange={(e) => setFormScamTypes(e.target.value)}
              placeholder="Scam types (comma-separated)"
              className="md:col-span-3 rounded-xl border border-slate-700 bg-[#050A17] px-3.5 py-2.5 text-sm text-slate-100"
            />
            <input
              type="text"
              value={formSummary}
              onChange={(e) => setFormSummary(e.target.value)}
              placeholder="Risk summary for this city..."
              className="md:col-span-2 rounded-xl border border-slate-700 bg-[#050A17] px-3.5 py-2.5 text-sm text-slate-100"
            />
            <button
              type="submit"
              disabled={formSaving}
              className="rounded-xl bg-cyan-600 hover:bg-cyan-500 text-sm font-semibold text-white py-2.5 px-4 cursor-pointer"
            >
              {formSaving ? 'Geocoding & Saving...' : 'Save Risk Area'}
            </button>
          </form>
          {formError && <p className="text-xs text-rose-300">{formError}</p>}
        </section>
      )}

      {/* Map + Selected City Intelligence Panel */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        {/* Google Map Canvas */}
        <section className="lg:col-span-8 rounded-2xl border border-slate-800/80 bg-[#0A1124]/75 cyber-glass-panel overflow-hidden relative">
          <div className="w-full h-[500px] relative">
            {keyLoading ? (
              <div className="w-full h-full flex items-center justify-center text-sm text-slate-300">
                Initializing Global Cybercrime Map...
              </div>
            ) : !mapsApiKey ? (
              <div className="w-full h-full flex flex-col items-center justify-center p-6 text-center space-y-2">
                <AlertTriangle className="w-8 h-8 text-amber-300" aria-hidden="true" />
                <p className="text-sm font-semibold text-slate-100">
                  Google Maps API key not yet loaded
                </p>
                <p className="text-xs text-slate-400 max-w-md">
                  Restart the server after Google Maps provisioning to load live interactive map tiles, or explore all city & country cybercrime profiles alongside.
                </p>
              </div>
            ) : (
              <APIProvider apiKey={mapsApiKey} language={language} libraries={['marker', 'places']}>
                <GoogleMap
                  mapId="DEMO_MAP_ID"
                  colorScheme={ColorScheme.DARK}
                  defaultCenter={{ lat: 20, lng: 18 }}
                  defaultZoom={2.2}
                  gestureHandling="greedy"
                  internalUsageAttributionIds={['gmp_mcp_codeassist_v1_aistudio']}
                  className="w-full h-full"
                  style={{ width: '100%', height: '100%' }}
                >
                  <MapCameraController targetLocation={cameraTarget} zoom={cameraZoom} />
                  <PlacesLocatorBridge
                    pendingQuery={pendingLookup}
                    onResolved={handleLocationResolved}
                    onHandled={handleLookupDone}
                  />
                  <MapLoadingWatcher />
                  {filteredHotspots.map((spot) => (
                    <HotspotMarker
                      key={spot.id}
                      hotspot={spot}
                      isSelected={selectedHotspot?.id === spot.id && infoOpen}
                      onSelect={handleSelectHotspot}
                      onCloseInfo={() => setInfoOpen(false)}
                    />
                  ))}
                </GoogleMap>
              </APIProvider>
            )}
          </div>

          {/* Map Legend Strip */}
          <div className="px-4 py-3 border-t border-slate-800/80 bg-[#050A17]/85 flex flex-wrap items-center justify-between gap-3 text-xs">
            <div className="flex flex-wrap items-center gap-4">
              <span className="inline-flex items-center gap-1.5 text-rose-300">
                <span className="w-2.5 h-2.5 rounded-full bg-rose-600 inline-block" /> Critical (80+)
              </span>
              <span className="inline-flex items-center gap-1.5 text-orange-300">
                <span className="w-2.5 h-2.5 rounded-full bg-orange-600 inline-block" /> High Risk (65–79)
              </span>
              <span className="inline-flex items-center gap-1.5 text-amber-300">
                <span className="w-2.5 h-2.5 rounded-full bg-amber-600 inline-block" /> Elevated (45–64)
              </span>
              <span className="inline-flex items-center gap-1.5 text-emerald-300">
                <span className="w-2.5 h-2.5 rounded-full bg-emerald-600 inline-block" /> Moderate (&lt;45)
              </span>
            </div>
            <span className="text-slate-400">
              Showing {filteredHotspots.length} of {hotspots.length} monitored cities
            </span>
          </div>
        </section>

        {/* Right: Selected City / Country Threat Detail */}
        <section className="lg:col-span-4 rounded-2xl border border-slate-800/80 bg-[#0A1124]/75 cyber-glass-panel p-6 flex flex-col justify-between space-y-5">
          {selectedHotspot ? (
            <div className="space-y-4">
              <div className="flex items-start justify-between gap-3">
                <div>
                  <p className="text-xs text-cyan-300 font-medium">{selectedHotspot.region}</p>
                  <h2 className="font-display text-xl font-bold text-slate-50">
                    {selectedHotspot.city}, {selectedHotspot.country}
                  </h2>
                </div>
                <span
                  className={`px-2.5 py-1 rounded-lg border text-xs font-bold shrink-0 ${
                    RISK_STYLE[selectedHotspot.riskLevel].badgeClass
                  }`}
                >
                  {selectedHotspot.riskLevel}
                </span>
              </div>

              <div className="rounded-xl border border-slate-800 bg-[#050A17]/80 p-3.5 flex items-center justify-between">
                <div>
                  <p className="text-xs text-slate-400">Cybercrime Risk Index</p>
                  <p
                    className={`font-mono text-2xl font-bold tabular-nums ${
                      RISK_STYLE[selectedHotspot.riskLevel].textClass
                    }`}
                  >
                    {selectedHotspot.riskScore} / 100
                  </p>
                </div>
                <div className="text-right">
                  <p className="text-xs text-slate-400">Logged Reports</p>
                  <p className="font-mono text-lg font-semibold text-slate-100 tabular-nums">
                    {selectedHotspot.reportedIncidents.toLocaleString()}
                  </p>
                </div>
              </div>

              <div className="space-y-1.5">
                <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400">
                  Primary Threat Vectors
                </h3>
                <div className="flex flex-wrap gap-1.5">
                  {selectedHotspot.primaryScamTypes.map((scam) => (
                    <span
                      key={scam}
                      className="px-2.5 py-1 rounded-lg border border-slate-700/80 bg-black/30 text-xs text-slate-200"
                    >
                      {scam}
                    </span>
                  ))}
                </div>
              </div>

              <div className="space-y-1.5">
                <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400">
                  Threat Profile
                </h3>
                <p className="text-xs sm:text-sm text-slate-200 leading-relaxed">
                  {selectedHotspot.summary}
                </p>
              </div>

              <div className="rounded-xl border border-emerald-500/30 bg-emerald-950/25 p-3.5 space-y-1">
                <p className="text-xs font-semibold text-emerald-300 flex items-center gap-1.5">
                  <ShieldCheck className="w-4 h-4" aria-hidden="true" />
                  <span>Safety Precaution</span>
                </p>
                <p className="text-xs text-slate-200 leading-relaxed">
                  {selectedHotspot.safetyAdvice}
                </p>
              </div>
            </div>
          ) : (
            <div className="text-sm text-slate-400">
              Click any pin on the map or a city below to inspect cybercrime activity.
            </div>
          )}

          {isOwner && selectedHotspot && (
            <button
              type="button"
              onClick={() => void onDeleteHotspot(selectedHotspot.id)}
              className="w-full inline-flex items-center justify-center gap-1.5 px-3.5 py-2 rounded-xl border border-rose-500/35 bg-rose-950/30 hover:bg-rose-900/40 text-xs font-medium text-rose-200 cursor-pointer"
            >
              <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Remove Hotspot (Owner)</span>
            </button>
          )}
        </section>
      </div>

      {/* Monitored Cities & Countries Quick Grid */}
      <section className="rounded-2xl border border-slate-800/80 bg-[#0A1124]/75 cyber-glass-panel p-6 space-y-4">
        <div className="flex items-center justify-between gap-2">
          <h2 className="font-display text-lg font-bold text-slate-50">
            {copy.mapHotspotDirectoryTitle}
          </h2>
          <button
            type="button"
            onClick={() => {
              setCountryFilter('ALL');
              setRiskFilter('ALL');
              setSearchQuery('');
              setCameraTarget({ lat: 20, lng: 18 });
              setCameraZoom(2.2);
            }}
            className="text-xs text-cyan-300 hover:text-cyan-200 cursor-pointer"
          >
            Reset World View
          </button>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3">
          {filteredHotspots.map((spot) => {
            const palette = RISK_STYLE[spot.riskLevel];
            const active = selectedHotspot?.id === spot.id;
            return (
              <button
                key={spot.id}
                type="button"
                onClick={() => handleSelectHotspot(spot)}
                className={`text-left rounded-xl border p-4 transition-all cursor-pointer space-y-2 ${
                  active
                    ? 'border-cyan-400/60 bg-cyan-950/30'
                    : 'border-slate-800 bg-[#050A17]/75 hover:border-slate-600'
                }`}
              >
                <div className="flex items-start justify-between gap-2">
                  <div className="flex items-center gap-2 min-w-0">
                    <MapPin className={`w-4 h-4 shrink-0 ${palette.textClass}`} aria-hidden="true" />
                    <div className="min-w-0">
                      <p className="text-sm font-semibold text-slate-100 truncate">
                        {spot.city}, {spot.country}
                      </p>
                      <p className="text-[11px] text-slate-400">{spot.region}</p>
                    </div>
                  </div>
                  <span
                    className={`px-2 py-0.5 rounded border text-[11px] font-bold shrink-0 ${palette.badgeClass}`}
                  >
                    {spot.riskScore}
                  </span>
                </div>
                <p className="text-xs text-slate-300 line-clamp-2">{spot.primaryScamTypes.join(' · ')}</p>
              </button>
            );
          })}
        </div>
      </section>
    </div>
  );
}
