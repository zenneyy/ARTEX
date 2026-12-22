package db

import (
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"
	_ "time/tzdata" // Embed full IANA tzdata so slim containers & Windows resolve all regions/countries consistently.
)

// knownIANACanonical maps lowercased IANA timezone identifiers (including key links/aliases)
// to their canonical IANA case so programmatic callers with mixed casing resolve accurately.
var knownIANACanonical = buildIANACanonicalIndex()

func buildIANACanonicalIndex() map[string]string {
	zones := []string{
		"UTC",
		"Africa/Abidjan", "Africa/Accra", "Africa/Addis_Ababa", "Africa/Algiers", "Africa/Asmara",
		"Africa/Bamako", "Africa/Bangui", "Africa/Banjul", "Africa/Bissau", "Africa/Blantyre",
		"Africa/Brazzaville", "Africa/Bujumbura", "Africa/Cairo", "Africa/Casablanca", "Africa/Ceuta",
		"Africa/Conakry", "Africa/Dakar", "Africa/Dar_es_Salaam", "Africa/Djibouti", "Africa/Douala",
		"Africa/El_Aaiun", "Africa/Freetown", "Africa/Gaborone", "Africa/Harare", "Africa/Johannesburg",
		"Africa/Juba", "Africa/Kampala", "Africa/Khartoum", "Africa/Kigali", "Africa/Kinshasa",
		"Africa/Lagos", "Africa/Libreville", "Africa/Lome", "Africa/Luanda", "Africa/Lubumbashi",
		"Africa/Lusaka", "Africa/Malabo", "Africa/Maputo", "Africa/Maseru", "Africa/Mbabane",
		"Africa/Mogadishu", "Africa/Monrovia", "Africa/Nairobi", "Africa/Ndjamena", "Africa/Niamey",
		"Africa/Nouakchott", "Africa/Ouagadougou", "Africa/Porto-Novo", "Africa/Sao_Tome",
		"Africa/Tripoli", "Africa/Tunis", "Africa/Windhoek",
		"America/Adak", "America/Anchorage", "America/Anguilla", "America/Antigua", "America/Araguaina",
		"America/Argentina/Buenos_Aires", "America/Argentina/Catamarca", "America/Argentina/Cordoba",
		"America/Argentina/Jujuy", "America/Argentina/La_Rioja", "America/Argentina/Mendoza",
		"America/Argentina/Rio_Gallegos", "America/Argentina/Salta", "America/Argentina/San_Juan",
		"America/Argentina/San_Luis", "America/Argentina/Tucuman", "America/Argentina/Ushuaia",
		"America/Aruba", "America/Asuncion", "America/Atikokan", "America/Bahia", "America/Bahia_Banderas",
		"America/Barbados", "America/Belem", "America/Belize", "America/Blanc-Sablon", "America/Boa_Vista",
		"America/Bogota", "America/Boise", "America/Cambridge_Bay", "America/Campo_Grande", "America/Cancun",
		"America/Caracas", "America/Cayenne", "America/Cayman", "America/Chicago", "America/Chihuahua",
		"America/Ciudad_Juarez", "America/Costa_Rica", "America/Creston", "America/Cuiaba", "America/Curacao",
		"America/Danmarkshavn", "America/Dawson", "America/Dawson_Creek", "America/Denver", "America/Detroit",
		"America/Dominica", "America/Edmonton", "America/Eirunepe", "America/El_Salvador", "America/Fort_Nelson",
		"America/Fortaleza", "America/Glace_Bay", "America/Goose_Bay", "America/Grand_Turk", "America/Grenada",
		"America/Guadeloupe", "America/Guatemala", "America/Guayaquil", "America/Guyana", "America/Halifax",
		"America/Havana", "America/Hermosillo", "America/Indiana/Indianapolis", "America/Indiana/Knox",
		"America/Indiana/Marengo", "America/Indiana/Petersburg", "America/Indiana/Tell_City", "America/Indiana/Vevay",
		"America/Indiana/Vincennes", "America/Indiana/Winamac", "America/Inuvik", "America/Iqaluit",
		"America/Jamaica", "America/Juneau", "America/Kentucky/Louisville", "America/Kentucky/Monticello",
		"America/Kralendijk", "America/La_Paz", "America/Lima", "America/Los_Angeles", "America/Lower_Princes",
		"America/Maceio", "America/Managua", "America/Manaus", "America/Marigot", "America/Martinique",
		"America/Matamoros", "America/Mazatlan", "America/Menominee", "America/Merida", "America/Metlakatla",
		"America/Mexico_City", "America/Miquelon", "America/Moncton", "America/Monterrey", "America/Montevideo",
		"America/Montserrat", "America/Nassau", "America/New_York", "America/Nome", "America/Noronha",
		"America/North_Dakota/Beulah", "America/North_Dakota/Center", "America/North_Dakota/New_Salem",
		"America/Nuuk", "America/Ojinaga", "America/Panama", "America/Paramaribo", "America/Phoenix",
		"America/Port-au-Prince", "America/Port_of_Spain", "America/Porto_Velho", "America/Puerto_Rico",
		"America/Punta_Arenas", "America/Rankin_Inlet", "America/Recife", "America/Regina", "America/Resolute",
		"America/Rio_Branco", "America/Santarem", "America/Santiago", "America/Santo_Domingo", "America/Sao_Paulo",
		"America/Scoresbysund", "America/Sitka", "America/St_Barthelemy", "America/St_Johns", "America/St_Kitts",
		"America/St_Lucia", "America/St_Thomas", "America/St_Vincent", "America/Swift_Current", "America/Tegucigalpa",
		"America/Thule", "America/Tijuana", "America/Toronto", "America/Tortola", "America/Vancouver",
		"America/Whitehorse", "America/Winnipeg", "America/Yakutat",
		"Antarctica/Casey", "Antarctica/Davis", "Antarctica/DumontDUrville", "Antarctica/Macquarie",
		"Antarctica/Mawson", "Antarctica/McMurdo", "Antarctica/Palmer", "Antarctica/Rothera",
		"Antarctica/Syowa", "Antarctica/Troll", "Antarctica/Vostok",
		"Arctic/Longyearbyen",
		"Asia/Aden", "Asia/Almaty", "Asia/Amman", "Asia/Anadyr", "Asia/Aqtau", "Asia/Aqtobe",
		"Asia/Ashgabat", "Asia/Atyrau", "Asia/Baghdad", "Asia/Bahrain", "Asia/Baku", "Asia/Bangkok",
		"Asia/Barnaul", "Asia/Beirut", "Asia/Bishkek", "Asia/Brunei", "Asia/Chita", "Asia/Choibalsan",
		"Asia/Colombo", "Asia/Damascus", "Asia/Dhaka", "Asia/Dili", "Asia/Dubai", "Asia/Dushanbe",
		"Asia/Famagusta", "Asia/Gaza", "Asia/Hebron", "Asia/Ho_Chi_Minh", "Asia/Hong_Kong", "Asia/Hovd",
		"Asia/Irkutsk", "Asia/Jakarta", "Asia/Jayapura", "Asia/Jerusalem", "Asia/Kabul", "Asia/Kamchatka",
		"Asia/Karachi", "Asia/Kathmandu", "Asia/Khandyga", "Asia/Kolkata", "Asia/Krasnoyarsk",
		"Asia/Kuala_Lumpur", "Asia/Kuching", "Asia/Kuwait", "Asia/Macau", "Asia/Magadan", "Asia/Makassar",
		"Asia/Manila", "Asia/Muscat", "Asia/Nicosia", "Asia/Novokuznetsk", "Asia/Novosibirsk", "Asia/Omsk",
		"Asia/Oral", "Asia/Phnom_Penh", "Asia/Pontianak", "Asia/Pyongyang", "Asia/Qatar", "Asia/Qostanay",
		"Asia/Qyzylorda", "Asia/Riyadh", "Asia/Sakhalin", "Asia/Samarkand", "Asia/Seoul", "Asia/Shanghai",
		"Asia/Singapore", "Asia/Srednekolymsk", "Asia/Taipei", "Asia/Tashkent", "Asia/Tbilisi",
		"Asia/Tehran", "Asia/Thimphu", "Asia/Tokyo", "Asia/Tomsk", "Asia/Ulaanbaatar", "Asia/Urumqi",
		"Asia/Ust-Nera", "Asia/Vientiane", "Asia/Vladivostok", "Asia/Yakutsk", "Asia/Yangon",
		"Asia/Yekaterinburg", "Asia/Yerevan",
		"Atlantic/Azores", "Atlantic/Bermuda", "Atlantic/Canary", "Atlantic/Cape_Verde", "Atlantic/Faroe",
		"Atlantic/Madeira", "Atlantic/Reykjavik", "Atlantic/South_Georgia", "Atlantic/St_Helena",
		"Atlantic/Stanley",
		"Australia/Adelaide", "Australia/Brisbane", "Australia/Broken_Hill", "Australia/Darwin",
		"Australia/Eucla", "Australia/Hobart", "Australia/Lindeman", "Australia/Lord_Howe",
		"Australia/Melbourne", "Australia/Perth", "Australia/Sydney",
		"Europe/Amsterdam", "Europe/Andorra", "Europe/Astrakhan", "Europe/Athens", "Europe/Belgrade",
		"Europe/Berlin", "Europe/Bratislava", "Europe/Brussels", "Europe/Bucharest", "Europe/Budapest",
		"Europe/Busingen", "Europe/Chisinau", "Europe/Copenhagen", "Europe/Dublin", "Europe/Gibraltar",
		"Europe/Guernsey", "Europe/Helsinki", "Europe/Isle_of_Man", "Europe/Istanbul", "Europe/Jersey",
		"Europe/Kaliningrad", "Europe/Kirov", "Europe/Kyiv", "Europe/Lisbon", "Europe/Ljubljana",
		"Europe/London", "Europe/Luxembourg", "Europe/Madrid", "Europe/Malta", "Europe/Mariehamn",
		"Europe/Minsk", "Europe/Monaco", "Europe/Moscow", "Europe/Oslo", "Europe/Paris",
		"Europe/Podgorica", "Europe/Prague", "Europe/Riga", "Europe/Rome", "Europe/Samara",
		"Europe/San_Marino", "Europe/Sarajevo", "Europe/Saratov", "Europe/Simferopol", "Europe/Skopje",
		"Europe/Sofia", "Europe/Stockholm", "Europe/Tallinn", "Europe/Tirane", "Europe/Ulyanovsk",
		"Europe/Vaduz", "Europe/Vatican", "Europe/Vienna", "Europe/Vilnius", "Europe/Volgograd",
		"Europe/Warsaw", "Europe/Zagreb", "Europe/Zurich",
		"Indian/Antananarivo", "Indian/Chagos", "Indian/Christmas", "Indian/Cocos", "Indian/Comoro",
		"Indian/Kerguelen", "Indian/Mahe", "Indian/Maldives", "Indian/Mauritius", "Indian/Mayotte",
		"Indian/Reunion",
		"Pacific/Apia", "Pacific/Auckland", "Pacific/Bougainville", "Pacific/Chatham", "Pacific/Chuuk",
		"Pacific/Easter", "Pacific/Efate", "Pacific/Fakaofo", "Pacific/Fiji", "Pacific/Funafuti",
		"Pacific/Galapagos", "Pacific/Gambier", "Pacific/Guadalcanal", "Pacific/Guam", "Pacific/Honolulu",
		"Pacific/Kanton", "Pacific/Kiritimati", "Pacific/Kosrae", "Pacific/Kwajalein", "Pacific/Majuro",
		"Pacific/Marquesas", "Pacific/Midway", "Pacific/Nauru", "Pacific/Niue", "Pacific/Norfolk",
		"Pacific/Noumea", "Pacific/Pago_Pago", "Pacific/Palau", "Pacific/Pitcairn", "Pacific/Pohnpei",
		"Pacific/Port_Moresby", "Pacific/Rarotonga", "Pacific/Saipan", "Pacific/Tahiti", "Pacific/Tarawa",
		"Pacific/Tongatapu", "Pacific/Wake", "Pacific/Wallis",
	}
	idx := make(map[string]string, len(zones)+8)
	for _, z := range zones {
		idx[strings.ToLower(z)] = z
	}
	// Historical / commonly entered IANA aliases.
	idx["asia/calcutta"] = "Asia/Kolkata"
	idx["asia/saigon"] = "Asia/Ho_Chi_Minh"
	idx["asia/katmandu"] = "Asia/Kathmandu"
	idx["asia/rangoon"] = "Asia/Yangon"
	idx["europe/kiev"] = "Europe/Kyiv"
	idx["america/buenos_aires"] = "America/Argentina/Buenos_Aires"
	idx["pacific/enderbury"] = "Pacific/Kanton"
	idx["asia/chongqing"] = "Asia/Shanghai"
	return idx
}

var (
	fixedZoneCacheMu sync.RWMutex
	fixedZoneCache   = map[string]*time.Location{}
)

func cachedFixedZone(canonical string, offsetSeconds int) *time.Location {
	if offsetSeconds == 0 {
		return time.UTC
	}
	fixedZoneCacheMu.RLock()
	loc := fixedZoneCache[canonical]
	fixedZoneCacheMu.RUnlock()
	if loc != nil {
		return loc
	}
	loc = time.FixedZone(canonical, offsetSeconds)
	fixedZoneCacheMu.Lock()
	fixedZoneCache[canonical] = loc
	fixedZoneCacheMu.Unlock()
	return loc
}

// parseFixedUTCOffset parses "UTC+05:30", "UTC-8", "GMT+02:00", "+09:30", "-05:00", "UTC+0530".
func parseFixedUTCOffset(raw string) (canonical string, offsetSeconds int, ok bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", 0, false
	}
	// Normalize Unicode minus (U+2212) and spaces around +/-.
	s = strings.ReplaceAll(s, "\u2212", "-")
	s = strings.ReplaceAll(s, " ", "")
	up := strings.ToUpper(s)

	switch up {
	case "UTC", "Z", "UCT", "GMT", "ETC/UTC", "ETC/UCT", "ETC/GMT":
		return "UTC", 0, true
	}

	var rest string
	switch {
	case strings.HasPrefix(up, "UTC+") || strings.HasPrefix(up, "UTC-"):
		rest = up[3:]
	case strings.HasPrefix(up, "GMT+") || strings.HasPrefix(up, "GMT-"):
		rest = up[3:]
	case strings.HasPrefix(up, "+") || strings.HasPrefix(up, "-"):
		rest = up
	default:
		return "", 0, false
	}

	if len(rest) < 2 {
		return "", 0, false
	}
	sign := 1
	if rest[0] == '-' {
		sign = -1
	} else if rest[0] != '+' {
		return "", 0, false
	}
	body := rest[1:]

	var hours, mins int
	var err error
	switch {
	case strings.Contains(body, ":"):
		parts := strings.Split(body, ":")
		if len(parts) != 2 || len(parts[0]) < 1 || len(parts[0]) > 2 || len(parts[1]) != 2 {
			return "", 0, false
		}
		hours, err = strconv.Atoi(parts[0])
		if err != nil {
			return "", 0, false
		}
		mins, err = strconv.Atoi(parts[1])
		if err != nil {
			return "", 0, false
		}
	case len(body) == 1 || len(body) == 2:
		hours, err = strconv.Atoi(body)
		if err != nil {
			return "", 0, false
		}
		mins = 0
	case len(body) == 4:
		hours, err = strconv.Atoi(body[:2])
		if err != nil {
			return "", 0, false
		}
		mins, err = strconv.Atoi(body[2:])
		if err != nil {
			return "", 0, false
		}
	default:
		return "", 0, false
	}

	if hours < 0 || hours > 14 || mins < 0 || mins > 59 {
		return "", 0, false
	}
	totalMins := sign * (hours*60 + mins)
	// Standard world timezones span UTC-12:00 (-720m) through UTC+14:00 (+840m).
	if totalMins < -12*60 || totalMins > 14*60 {
		return "", 0, false
	}
	if totalMins == 0 {
		return "UTC", 0, true
	}
	signChar := "+"
	absMins := totalMins
	if totalMins < 0 {
		signChar = "-"
		absMins = -totalMins
	}
	canon := fmt.Sprintf("UTC%s%02d:%02d", signChar, absMins/60, absMins%60)
	return canon, totalMins * 60, true
}

// ResolveTimezone validates and resolves any supported timezone string:
//   - "" -> ("", time.UTC, nil)
//   - "Local" / "System" -> ("Local", time.Local, nil)
//   - "UTC", "Z", "GMT", "UTC±HH[:MM]", "±HH:MM" -> canonical "UTC" or "UTC±HH:MM" + FixedZone
//   - IANA region/country zone (e.g. "Europe/Vienna", "Asia/Kolkata", "America/New_York",
//     case-insensitive canonicalization) -> canonical IANA name + loaded *time.Location
func ResolveTimezone(raw string) (string, *time.Location, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", time.UTC, nil
	}
	low := strings.ToLower(trimmed)
	if low == "local" || low == "system" || low == "system_local" {
		return "Local", time.Local, nil
	}
	if canon, offsetSec, ok := parseFixedUTCOffset(trimmed); ok {
		return canon, cachedFixedZone(canon, offsetSec), nil
	}
	if canon, ok := knownIANACanonical[low]; ok {
		if loc, err := time.LoadLocation(canon); err == nil {
			return canon, loc, nil
		}
	}
	if loc, err := time.LoadLocation(trimmed); err == nil {
		name := loc.String()
		if canon, ok := knownIANACanonical[strings.ToLower(name)]; ok {
			name = canon
		} else {
			name = trimmed
		}
		return name, loc, nil
	} else {
		return "", nil, err
	}
}

// ResolveLocationOrUTC resolves a timezone string to its *time.Location, defaulting to time.UTC
// when raw is empty or invalid.
func ResolveLocationOrUTC(raw string) *time.Location {
	_, loc, err := ResolveTimezone(raw)
	if err != nil || loc == nil {
		return time.UTC
	}
	return loc
}

// FormatUTCOffset formats loc's offset at instant t as "UTC+HH:MM" / "UTC-HH:MM" / "UTC+00:00".
func FormatUTCOffset(loc *time.Location, t time.Time) string {
	if loc == nil {
		loc = time.UTC
	}
	_, offset := t.In(loc).Zone()
	if offset == 0 {
		return "UTC+00:00"
	}
	sign := "+"
	if offset < 0 {
		sign = "-"
		offset = -offset
	}
	totalMins := offset / 60
	return fmt.Sprintf("UTC%s%02d:%02d", sign, totalMins/60, totalMins%60)
}
