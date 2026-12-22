"use client";

import * as React from "react";

import { CheckIcon, ChevronsUpDownIcon, GlobeIcon, SearchIcon } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import {
  buildTimezoneCatalog,
  formatClockInTimezone,
  getBrowserTimezone,
  type TimezoneEntry,
  type TimezoneRegion,
} from "@/lib/timezones";
import { cn } from "@/lib/utils";

const REGION_TABS: { key: TimezoneRegion; label: string }[] = [
  { key: "All", label: "All" },
  { key: "UTC", label: "UTC / Offsets" },
  { key: "Europe", label: "Europe" },
  { key: "Asia", label: "Asia" },
  { key: "Americas", label: "Americas" },
  { key: "Africa", label: "Africa" },
  { key: "Pacific", label: "Pacific" },
  { key: "Other", label: "Other" },
];

export interface TimezoneSelectorProps {
  id?: string;
  value: string;
  onChange: (timezone: string) => void;
  disabled?: boolean;
  allowEmpty?: boolean;
  emptyLabel?: string;
  includeSystemLocal?: boolean;
  className?: string;
  placeholder?: string;
  portalContainer?: React.RefObject<HTMLElement | null> | HTMLElement | null;
}

/**
 * Searchable selector covering UTC, all fixed UTC offsets (UTC-12:00..UTC+14:00),
 * and all IANA country/region timezones worldwide.
 */
export function TimezoneSelector({
  id,
  value,
  onChange,
  disabled = false,
  allowEmpty = false,
  emptyLabel = "UTC (Default)",
  includeSystemLocal = true,
  className,
  placeholder = "UTC",
  portalContainer,
}: TimezoneSelectorProps) {
  const [open, setOpen] = React.useState(false);
  const [search, setSearch] = React.useState("");
  const [region, setRegion] = React.useState<TimezoneRegion>("All");
  const [nowTick, setNowTick] = React.useState(() => new Date());

  React.useEffect(() => {
    const timer = setInterval(() => setNowTick(new Date()), 30_000);
    return () => clearInterval(timer);
  }, []);

  const catalog = React.useMemo(() => {
    const items = buildTimezoneCatalog(nowTick);
    return includeSystemLocal ? items : items.filter((item) => item.kind !== "system");
  }, [includeSystemLocal, nowTick]);

  const browserTZ = React.useMemo(() => getBrowserTimezone(), []);

  const activeID = value.trim() || (allowEmpty ? "" : "UTC");
  const activeEntry = React.useMemo<TimezoneEntry | undefined>(
    () => catalog.find((e) => e.id.toLowerCase() === (activeID || "UTC").toLowerCase()),
    [catalog, activeID],
  );
  const activeClock = React.useMemo(
    () => formatClockInTimezone(activeID || "UTC", nowTick),
    [activeID, nowTick],
  );

  const filtered = React.useMemo(() => {
    const q = search.trim().toLowerCase();
    const tokens = q ? q.split(/\s+/).filter(Boolean) : [];
    return catalog.filter((item) => {
      if (region !== "All" && item.region !== region) return false;
      if (tokens.length === 0) return true;
      return tokens.every((tok) => item.searchText.includes(tok));
    });
  }, [catalog, region, search]);

  function selectZone(next: string) {
    onChange(next);
    setOpen(false);
    setSearch("");
  }

  return (
    <Popover open={open} onOpenChange={setOpen} modal={false}>
      <PopoverTrigger asChild>
        <Button
          id={id}
          type="button"
          variant="outline"
          role="combobox"
          aria-expanded={open}
          disabled={disabled}
          className={cn(
            "h-auto min-h-9 w-full justify-between gap-2 px-3 py-1.5 text-left font-normal",
            className,
          )}
        >
          <div className="flex min-w-0 flex-1 items-center gap-2">
            <GlobeIcon className="size-3.5 shrink-0 text-muted-foreground" />
            <div className="flex min-w-0 flex-1 flex-col">
              <div className="flex items-center gap-1.5 truncate">
                <span className="truncate font-medium font-mono text-xs">
                  {activeID || emptyLabel || placeholder}
                </span>
                <Badge variant="secondary" className="h-4 shrink-0 px-1.5 font-mono text-[10px]">
                  {activeClock.offsetLabel}
                </Badge>
                <span className="shrink-0 font-mono text-[11px] text-muted-foreground tabular-nums">
                  {activeClock.hhmm}
                </span>
              </div>
              {activeEntry?.countries ? (
                <span className="truncate text-[11px] text-muted-foreground">{activeEntry.countries}</span>
              ) : null}
            </div>
          </div>
          <ChevronsUpDownIcon className="size-3.5 shrink-0 text-muted-foreground" />
        </Button>
      </PopoverTrigger>
      <PopoverContent
        align="start"
        className="w-[min(92vw,440px)] p-0"
        portalContainer={portalContainer}
        onWheel={(e) => e.stopPropagation()}
      >
        <div className="space-y-2 border-b p-2">
          <div className="relative">
            <SearchIcon className="pointer-events-none absolute top-2.5 left-2.5 size-3.5 text-muted-foreground" />
            <Input
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search UTC+05:30, country (Austria, India), city, or region..."
              className="h-8 pl-8 text-xs"
            />
          </div>
          <div className="flex flex-wrap items-center gap-1">
            {allowEmpty && (
              <Button
                type="button"
                size="xs"
                variant={value.trim() === "" ? "default" : "secondary"}
                className="h-6 px-2 text-[11px]"
                onClick={() => selectZone("")}
              >
                Default (UTC)
              </Button>
            )}
            <Button
              type="button"
              size="xs"
              variant={value.trim().toUpperCase() === "UTC" ? "default" : "secondary"}
              className="h-6 px-2 font-mono text-[11px]"
              onClick={() => selectZone("UTC")}
            >
              UTC
            </Button>
            <Button
              type="button"
              size="xs"
              variant={value.trim() === browserTZ ? "default" : "outline"}
              className="h-6 px-2 text-[11px]"
              onClick={() => selectZone(browserTZ)}
              title={`Browser timezone: ${browserTZ}`}
            >
              Browser: {browserTZ}
            </Button>
          </div>
          <div className="flex flex-wrap gap-1">
            {REGION_TABS.map((tab) => (
              <button
                key={tab.key}
                type="button"
                onClick={() => setRegion(tab.key)}
                className={cn(
                  "rounded px-1.5 py-0.5 text-[11px] transition-colors",
                  region === tab.key
                    ? "bg-primary font-medium text-primary-foreground"
                    : "bg-muted/60 text-muted-foreground hover:bg-muted",
                )}
              >
                {tab.label}
              </button>
            ))}
          </div>
        </div>

        <div
          className="max-h-72 overflow-y-auto overscroll-contain p-1"
          onWheel={(e) => e.stopPropagation()}
        >
          {filtered.length === 0 ? (
            <div className="px-3 py-6 text-center text-muted-foreground text-xs">
              No matching UTC offset, country, region, or IANA zone.
            </div>
          ) : (
            filtered.map((item) => {
              const selected =
                (activeID || "UTC").toLowerCase() === item.id.toLowerCase();
              const clock = formatClockInTimezone(item.id, nowTick);
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => selectZone(item.id)}
                  className={cn(
                    "flex w-full items-start justify-between gap-2 rounded-md px-2 py-1.5 text-left text-xs transition-colors hover:bg-accent hover:text-accent-foreground",
                    selected && "bg-accent/70",
                  )}
                >
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center gap-1.5">
                      <CheckIcon
                        className={cn(
                          "size-3.5 shrink-0",
                          selected ? "text-primary opacity-100" : "opacity-0",
                        )}
                      />
                      <span className="truncate font-medium font-mono">{item.id}</span>
                      <Badge variant="outline" className="h-4 px-1 font-mono text-[10px]">
                        {item.kind === "system" ? "OS" : clock.offsetLabel}
                      </Badge>
                    </div>
                    {item.countries && (
                      <div className="truncate pl-5 text-[11px] text-muted-foreground">
                        {item.countries}
                      </div>
                    )}
                  </div>
                  <span className="shrink-0 font-mono text-[11px] text-muted-foreground tabular-nums">
                    {clock.hhmm}
                  </span>
                </button>
              );
            })
          )}
        </div>
        <div className="flex items-center justify-between border-t bg-muted/30 px-2.5 py-1.5 text-[10px] text-muted-foreground">
          <span>{filtered.length} zones shown</span>
          <span className="font-mono">UTC now: {nowTick.toISOString().slice(11, 16)}</span>
        </div>
      </PopoverContent>
    </Popover>
  );
}
