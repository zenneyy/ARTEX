// Comprehensive UTC, fixed UTC offset, and global IANA country/region timezone catalog.

export type TimezoneRegion = "All" | "UTC" | "Europe" | "Asia" | "Americas" | "Africa" | "Pacific" | "Other";

export interface TimezoneEntry {
  id: string;
  kind: "utc" | "offset" | "iana" | "system";
  region: Exclude<TimezoneRegion, "All">;
  label: string;
  countries: string;
  offsetMinutes: number;
  offsetLabel: string;
  searchText: string;
}

const FIXED_UTC_ZONES: { id: string; offsetMinutes: number; countries: string }[] = [
  { id: "UTC", offsetMinutes: 0, countries: "Coordinated Universal Time · 世界协调时间 (GMT / Z)" },
  { id: "UTC-12:00", offsetMinutes: -720, countries: "Baker Island, Howland Island · 国际日期变更线西" },
  { id: "UTC-11:00", offsetMinutes: -660, countries: "American Samoa, Niue · 美属萨摩亚, 纽埃" },
  {
    id: "UTC-10:00",
    offsetMinutes: -600,
    countries: "United States (Hawaii), Cook Islands, French Polynesia (Tahiti) · 夏威夷",
  },
  { id: "UTC-09:30", offsetMinutes: -570, countries: "French Polynesia (Marquesas Islands) · 马克萨斯群岛" },
  { id: "UTC-09:00", offsetMinutes: -540, countries: "United States (Alaska), Gambier Islands · 阿拉斯加" },
  {
    id: "UTC-08:00",
    offsetMinutes: -480,
    countries: "United States (Pacific), Canada (BC/Yukon), Mexico (Baja) · 太平洋时间",
  },
  {
    id: "UTC-07:00",
    offsetMinutes: -420,
    countries: "United States (Mountain), Canada (Alberta), Mexico (Sonora) · 山地时间",
  },
  {
    id: "UTC-06:00",
    offsetMinutes: -360,
    countries: "United States (Central), Mexico, Costa Rica, Guatemala · 中部时间",
  },
  {
    id: "UTC-05:00",
    offsetMinutes: -300,
    countries: "United States (Eastern), Canada (Toronto), Colombia, Peru, Cuba · 东部时间",
  },
  {
    id: "UTC-04:00",
    offsetMinutes: -240,
    countries: "Canada (Atlantic), Venezuela, Chile, Bolivia, Dominican Republic · 大西洋时间",
  },
  { id: "UTC-03:30", offsetMinutes: -210, countries: "Canada (Newfoundland) · 纽芬兰" },
  {
    id: "UTC-03:00",
    offsetMinutes: -180,
    countries: "Brazil (São Paulo), Argentina, Uruguay, Chile (Punta Arenas) · 巴西/阿根廷",
  },
  {
    id: "UTC-02:00",
    offsetMinutes: -120,
    countries: "South Georgia, Brazil (Fernando de Noronha), Greenland · 大西洋中",
  },
  { id: "UTC-01:00", offsetMinutes: -60, countries: "Portugal (Azores), Cabo Verde · 佛得角/亚速尔" },
  {
    id: "UTC+00:00",
    offsetMinutes: 0,
    countries: "United Kingdom, Ireland, Portugal, Iceland, Ghana, Morocco · 零时区",
  },
  {
    id: "UTC+01:00",
    offsetMinutes: 60,
    countries: "Austria, Germany, France, Italy, Spain, Switzerland, Poland, Nigeria · 中欧/西非",
  },
  {
    id: "UTC+02:00",
    offsetMinutes: 120,
    countries: "Egypt, South Africa, Greece, Finland, Ukraine, Israel, Romania · 东欧/南非",
  },
  {
    id: "UTC+03:00",
    offsetMinutes: 180,
    countries: "Turkey, Saudi Arabia, Russia (Moscow), Kenya, Iraq, Qatar · 莫斯科/土耳其/沙特",
  },
  { id: "UTC+03:30", offsetMinutes: 210, countries: "Iran (Tehran) · 伊朗" },
  { id: "UTC+04:00", offsetMinutes: 240, countries: "UAE (Dubai), Oman, Azerbaijan, Georgia, Armenia · 阿联酋/迪拜" },
  { id: "UTC+04:30", offsetMinutes: 270, countries: "Afghanistan (Kabul) · 阿富汗" },
  {
    id: "UTC+05:00",
    offsetMinutes: 300,
    countries: "Pakistan, Uzbekistan, Kazakhstan (West), Maldives · 巴基斯坦/乌兹别克",
  },
  { id: "UTC+05:30", offsetMinutes: 330, countries: "India, Sri Lanka · 印度/斯里兰卡" },
  { id: "UTC+05:45", offsetMinutes: 345, countries: "Nepal (Kathmandu) · 尼泊尔" },
  {
    id: "UTC+06:00",
    offsetMinutes: 360,
    countries: "Bangladesh, Kazakhstan (East), Kyrgyzstan, Bhutan · 孟加拉/阿拉木图",
  },
  { id: "UTC+06:30", offsetMinutes: 390, countries: "Myanmar (Yangon), Cocos Islands · 缅甸" },
  {
    id: "UTC+07:00",
    offsetMinutes: 420,
    countries: "Thailand, Vietnam, Indonesia (Jakarta), Cambodia, Laos · 泰国/越南/印尼",
  },
  {
    id: "UTC+08:00",
    offsetMinutes: 480,
    countries: "China, Hong Kong, Taiwan, Singapore, Malaysia, Philippines, Australia (Perth) · 北京/新加坡",
  },
  { id: "UTC+08:45", offsetMinutes: 525, countries: "Australia (Eucla) · 尤克拉" },
  { id: "UTC+09:00", offsetMinutes: 540, countries: "Japan, South Korea, North Korea, Timor-Leste, Palau · 日本/韩国" },
  { id: "UTC+09:30", offsetMinutes: 570, countries: "Australia (Adelaide, Darwin) · 澳大利亚中部" },
  {
    id: "UTC+10:00",
    offsetMinutes: 600,
    countries: "Australia (Sydney/Melbourne/Brisbane), Guam, Papua New Guinea · 澳大利亚东部",
  },
  { id: "UTC+10:30", offsetMinutes: 630, countries: "Australia (Lord Howe Island) · 豪勋爵岛" },
  { id: "UTC+11:00", offsetMinutes: 660, countries: "Solomon Islands, New Caledonia, Vanuatu · 所罗门群岛" },
  { id: "UTC+12:00", offsetMinutes: 720, countries: "New Zealand, Fiji, Marshall Islands, Tuvalu · 新西兰/斐济" },
  { id: "UTC+12:45", offsetMinutes: 765, countries: "New Zealand (Chatham Islands) · 查塔姆群岛" },
  { id: "UTC+13:00", offsetMinutes: 780, countries: "Samoa, Tonga, Tokelau, Phoenix Islands · 汤加/萨摩亚" },
  { id: "UTC+14:00", offsetMinutes: 840, countries: "Kiribati (Line Islands / Kiritimati) · 基里巴斯" },
];

// Country, territory, and region tags indexed by IANA zone for instant global search.
const IANA_COUNTRY_HINTS: Record<string, string> = {
  "Europe/London": "United Kingdom (UK / GB) · 英国 伦敦",
  "Europe/Dublin": "Ireland (IE) · 爱尔兰 都柏林",
  "Europe/Lisbon": "Portugal (PT) · 葡萄牙 里斯本",
  "Europe/Madrid": "Spain (ES) · 西班牙 马德里",
  "Europe/Paris": "France (FR) · 法国 巴黎",
  "Europe/Brussels": "Belgium (BE) · 比利时 布鲁塞尔",
  "Europe/Amsterdam": "Netherlands (NL) · 荷兰 阿姆斯特丹",
  "Europe/Luxembourg": "Luxembourg (LU) · 卢森堡",
  "Europe/Berlin": "Germany (DE) · 德国 柏林",
  "Europe/Zurich": "Switzerland (CH), Liechtenstein · 瑞士 苏黎世",
  "Europe/Vienna": "Austria (AT / Österreich) · 奥地利 维也纳",
  "Europe/Rome": "Italy (IT), San Marino, Vatican · 意大利 罗马",
  "Europe/Prague": "Czechia / Czech Republic (CZ) · 捷克 布拉格",
  "Europe/Bratislava": "Slovakia (SK) · 斯洛伐克 布拉迪斯拉发",
  "Europe/Warsaw": "Poland (PL) · 波兰 华沙",
  "Europe/Budapest": "Hungary (HU) · 匈牙利 布达佩斯",
  "Europe/Copenhagen": "Denmark (DK) · 丹麦 哥本哈根",
  "Europe/Oslo": "Norway (NO) · 挪威 奥斯陆",
  "Europe/Stockholm": "Sweden (SE) · 瑞典 斯德哥尔摩",
  "Europe/Helsinki": "Finland (FI) · 芬兰 赫尔辛基",
  "Europe/Tallinn": "Estonia (EE) · 爱沙尼亚 塔林",
  "Europe/Riga": "Latvia (LV) · 拉脱维亚 里加",
  "Europe/Vilnius": "Lithuania (LT) · 立陶宛 维尔纽斯",
  "Europe/Athens": "Greece (GR) · 希腊 雅典",
  "Europe/Bucharest": "Romania (RO) · 罗马尼亚 布加勒斯特",
  "Europe/Sofia": "Bulgaria (BG) · 保加利亚 索菲亚",
  "Europe/Kyiv": "Ukraine (UA) · 乌克兰 基辅",
  "Europe/Chisinau": "Moldova (MD) · 摩尔多瓦",
  "Europe/Belgrade": "Serbia (RS) · 塞尔维亚 贝尔格莱德",
  "Europe/Zagreb": "Croatia (HR) · 克罗地亚 萨格勒布",
  "Europe/Ljubljana": "Slovenia (SI) · 斯洛文尼亚",
  "Europe/Sarajevo": "Bosnia and Herzegovina (BA) · 波黑",
  "Europe/Skopje": "North Macedonia (MK) · 北马其顿",
  "Europe/Podgorica": "Montenegro (ME) · 黑山",
  "Europe/Tirane": "Albania (AL) · 阿尔巴尼亚",
  "Europe/Minsk": "Belarus (BY) · 白俄罗斯 明斯克",
  "Europe/Moscow": "Russia (RU) · 俄罗斯 莫斯科",
  "Europe/Kaliningrad": "Russia (RU, Kaliningrad) · 俄罗斯 加里宁格勒",
  "Europe/Samara": "Russia (RU, Samara) · 俄罗斯 萨马拉",
  "Europe/Istanbul": "Turkey / Türkiye (TR) · 土耳其 伊斯坦布尔",
  "Europe/Malta": "Malta (MT) · 马耳他",
  "Europe/Monaco": "Monaco (MC) · 摩纳哥",
  "Europe/Andorra": "Andorra (AD) · 安道尔",
  "Europe/Gibraltar": "Gibraltar (GI) · 直布罗陀",
  "Europe/Vaduz": "Liechtenstein (LI) · 列支敦士登",
  "Atlantic/Reykjavik": "Iceland (IS) · 冰岛 雷克雅未克",
  "Atlantic/Azores": "Portugal (Azores, PT) · 亚速尔群岛",
  "Atlantic/Canary": "Spain (Canary Islands, ES) · 加那利群岛",
  "Atlantic/Cape_Verde": "Cabo Verde (CV) · 佛得角",
  "Atlantic/Bermuda": "Bermuda (BM) · 百慕大",
  "Asia/Shanghai": "China (CN) · 中国 上海/北京",
  "Asia/Urumqi": "China (Xinjiang, CN) · 中国 乌鲁木齐",
  "Asia/Hong_Kong": "Hong Kong SAR (HK) · 中国香港",
  "Asia/Macau": "Macau SAR (MO) · 中国澳门",
  "Asia/Taipei": "Taiwan (TW) · 中国台湾 台北",
  "Asia/Tokyo": "Japan (JP) · 日本 东京",
  "Asia/Seoul": "South Korea (KR) · 韩国 首尔",
  "Asia/Pyongyang": "North Korea (KP) · 朝鲜 平壤",
  "Asia/Singapore": "Singapore (SG) · 新加坡",
  "Asia/Kuala_Lumpur": "Malaysia (MY) · 马来西亚 吉隆坡",
  "Asia/Kuching": "Malaysia (Sarawak, MY) · 马来西亚 古晋",
  "Asia/Bangkok": "Thailand (TH) · 泰国 曼谷",
  "Asia/Ho_Chi_Minh": "Vietnam (VN) · 越南 胡志明/河内",
  "Asia/Jakarta": "Indonesia (WIB, ID) · 印度尼西亚 雅加达",
  "Asia/Makassar": "Indonesia (WITA, Bali, ID) · 印度尼西亚 巴厘岛",
  "Asia/Jayapura": "Indonesia (WIT, ID) · 印度尼西亚 查亚普拉",
  "Asia/Manila": "Philippines (PH) · 菲律宾 马尼拉",
  "Asia/Phnom_Penh": "Cambodia (KH) · 柬埔寨 金边",
  "Asia/Vientiane": "Laos (LA) · 老挝 万象",
  "Asia/Yangon": "Myanmar (MM) · 缅甸 仰光",
  "Asia/Brunei": "Brunei (BN) · 文莱",
  "Asia/Dili": "Timor-Leste (TL) · 东帝汶",
  "Asia/Kolkata": "India (IN) · 印度 新德里/孟买/加尔各答",
  "Asia/Colombo": "Sri Lanka (LK) · 斯里兰卡 科伦坡",
  "Asia/Kathmandu": "Nepal (NP) · 尼泊尔 加德满都",
  "Asia/Dhaka": "Bangladesh (BD) · 孟加拉国 达卡",
  "Asia/Thimphu": "Bhutan (BT) · 不丹",
  "Asia/Karachi": "Pakistan (PK) · 巴基斯坦 卡拉奇",
  "Asia/Kabul": "Afghanistan (AF) · 阿富汗 喀布尔",
  "Asia/Tehran": "Iran (IR) · 伊朗 德黑兰",
  "Asia/Dubai": "United Arab Emirates (UAE / AE) · 阿联酋 迪拜",
  "Asia/Riyadh": "Saudi Arabia (SA) · 沙特阿拉伯 利雅得",
  "Asia/Qatar": "Qatar (QA) · 卡塔尔 多哈",
  "Asia/Kuwait": "Kuwait (KW) · 科威特",
  "Asia/Bahrain": "Bahrain (BH) · 巴林",
  "Asia/Muscat": "Oman (OM) · 阿曼 马斯喀特",
  "Asia/Aden": "Yemen (YE) · 也门",
  "Asia/Baghdad": "Iraq (IQ) · 伊拉克 巴格达",
  "Asia/Amman": "Jordan (JO) · 约旦 安曼",
  "Asia/Damascus": "Syria (SY) · 叙利亚 大马士革",
  "Asia/Beirut": "Lebanon (LB) · 黎巴嫩 贝鲁特",
  "Asia/Jerusalem": "Israel (IL) · 以色列 耶路撒冷",
  "Asia/Nicosia": "Cyprus (CY) · 塞浦路斯",
  "Asia/Baku": "Azerbaijan (AZ) · 阿塞拜疆 巴库",
  "Asia/Tbilisi": "Georgia (GE) · 格鲁吉亚 第比利斯",
  "Asia/Yerevan": "Armenia (AM) · 亚美尼亚 埃里温",
  "Asia/Tashkent": "Uzbekistan (UZ) · 乌兹别克斯坦 塔什干",
  "Asia/Almaty": "Kazakhstan (KZ) · 哈萨克斯坦 阿拉木图",
  "Asia/Bishkek": "Kyrgyzstan (KG) · 吉尔吉斯斯坦",
  "Asia/Dushanbe": "Tajikistan (TJ) · 塔吉克斯坦",
  "Asia/Ashgabat": "Turkmenistan (TM) · 土库曼斯坦",
  "Asia/Ulaanbaatar": "Mongolia (MN) · 蒙古 乌兰巴托",
  "Asia/Yekaterinburg": "Russia (Urals, RU) · 俄罗斯 叶卡捷琳堡",
  "Asia/Novosibirsk": "Russia (Novosibirsk, RU) · 俄罗斯 新西伯利亚",
  "Asia/Vladivostok": "Russia (Vladivostok, RU) · 俄罗斯 海参崴",
  "America/New_York": "United States (Eastern, US) · 美国 纽约/华盛顿",
  "America/Chicago": "United States (Central, US) · 美国 芝加哥/达拉斯",
  "America/Denver": "United States (Mountain, US) · 美国 丹佛",
  "America/Phoenix": "United States (Arizona, US) · 美国 凤凰城",
  "America/Los_Angeles": "United States (Pacific, US) · 美国 洛杉矶/旧金山",
  "America/Anchorage": "United States (Alaska, US) · 美国 安克雷奇",
  "Pacific/Honolulu": "United States (Hawaii, US) · 美国 夏威夷",
  "America/Toronto": "Canada (Ontario/Quebec, CA) · 加拿大 多伦多",
  "America/Vancouver": "Canada (British Columbia, CA) · 加拿大 温哥华",
  "America/Edmonton": "Canada (Alberta, CA) · 加拿大 埃德蒙顿",
  "America/Winnipeg": "Canada (Manitoba, CA) · 加拿大 温尼伯",
  "America/Halifax": "Canada (Atlantic, CA) · 加拿大 哈利法克斯",
  "America/St_Johns": "Canada (Newfoundland, CA) · 加拿大 圣约翰斯",
  "America/Mexico_City": "Mexico (MX) · 墨西哥 墨西哥城",
  "America/Tijuana": "Mexico (Baja California, MX) · 墨西哥 蒂华纳",
  "America/Cancun": "Mexico (Quintana Roo, MX) · 墨西哥 坎昆",
  "America/Sao_Paulo": "Brazil (BR) · 巴西 圣保罗/里约",
  "America/Manaus": "Brazil (Amazonas, BR) · 巴西 马瑙斯",
  "America/Argentina/Buenos_Aires": "Argentina (AR) · 阿根廷 布宜诺斯艾利斯",
  "America/Santiago": "Chile (CL) · 智利 圣地亚哥",
  "America/Bogota": "Colombia (CO) · 哥伦比亚 波哥大",
  "America/Lima": "Peru (PE) · 秘鲁 利马",
  "America/Caracas": "Venezuela (VE) · 委内瑞拉 加拉加斯",
  "America/La_Paz": "Bolivia (BO) · 玻利维亚 拉巴斯",
  "America/Asuncion": "Paraguay (PY) · 巴拉圭",
  "America/Montevideo": "Uruguay (UY) · 乌拉圭 蒙得维的亚",
  "America/Guayaquil": "Ecuador (EC) · 厄瓜多尔",
  "America/Havana": "Cuba (CU) · 古巴 哈瓦那",
  "America/Jamaica": "Jamaica (JM) · 牙买加",
  "America/Panama": "Panama (PA) · 巴拿马",
  "America/Costa_Rica": "Costa Rica (CR) · 哥斯达黎加",
  "America/Guatemala": "Guatemala (GT) · 危地马拉",
  "America/El_Salvador": "El Salvador (SV) · 萨尔瓦多",
  "America/Tegucigalpa": "Honduras (HN) · 洪都拉斯",
  "America/Managua": "Nicaragua (NI) · 尼加拉瓜",
  "America/Puerto_Rico": "Puerto Rico (PR) · 波多黎各",
  "America/Santo_Domingo": "Dominican Republic (DO) · 多米尼加",
  "America/Port_of_Spain": "Trinidad and Tobago (TT) · 特立尼达和多巴哥",
  "America/Nuuk": "Greenland (GL) · 格陵兰 努克",
  "Africa/Cairo": "Egypt (EG) · 埃及 开罗",
  "Africa/Johannesburg": "South Africa (ZA), Lesotho, Eswatini · 南非 约翰内斯堡",
  "Africa/Lagos": "Nigeria (NG), Benin, Cameroon · 尼日利亚 拉各斯",
  "Africa/Nairobi": "Kenya (KE), Tanzania, Uganda, Ethiopia · 肯尼亚 内罗毕",
  "Africa/Addis_Ababa": "Ethiopia (ET) · 埃塞俄比亚 亚的斯亚贝巴",
  "Africa/Casablanca": "Morocco (MA) · 摩洛哥 卡萨布兰卡",
  "Africa/Algiers": "Algeria (DZ) · 阿尔及利亚",
  "Africa/Tunis": "Tunisia (TN) · 突尼斯",
  "Africa/Tripoli": "Libya (LY) · 利比亚 的黎波里",
  "Africa/Accra": "Ghana (GH) · 加纳 阿克拉",
  "Africa/Abidjan": "Côte d'Ivoire (CI) · 科特迪瓦",
  "Africa/Dakar": "Senegal (SN) · 塞内加尔 达喀尔",
  "Africa/Khartoum": "Sudan (SD) · 苏丹 喀土穆",
  "Africa/Kampala": "Uganda (UG) · 乌干达",
  "Africa/Dar_es_Salaam": "Tanzania (TZ) · 坦桑尼亚",
  "Africa/Kinshasa": "DR Congo (West, CD) · 刚果(金)",
  "Africa/Luanda": "Angola (AO) · 安哥拉",
  "Africa/Harare": "Zimbabwe (ZW) · 津巴布韦",
  "Africa/Maputo": "Mozambique (MZ) · 莫桑比克",
  "Africa/Windhoek": "Namibia (NA) · 纳米比亚",
  "Africa/Gaborone": "Botswana (BW) · 博茨瓦纳",
  "Africa/Lusaka": "Zambia (ZM) · 赞比亚",
  "Australia/Sydney": "Australia (NSW/ACT, AU) · 澳大利亚 悉尼",
  "Australia/Melbourne": "Australia (Victoria, AU) · 澳大利亚 墨尔本",
  "Australia/Brisbane": "Australia (Queensland, AU) · 澳大利亚 布里斯班",
  "Australia/Adelaide": "Australia (South Australia, AU) · 澳大利亚 阿德莱德",
  "Australia/Perth": "Australia (Western Australia, AU) · 澳大利亚 珀斯",
  "Australia/Darwin": "Australia (Northern Territory, AU) · 澳大利亚 达尔文",
  "Australia/Hobart": "Australia (Tasmania, AU) · 澳大利亚 霍巴特",
  "Pacific/Auckland": "New Zealand (NZ) · 新西兰 奥克兰",
  "Pacific/Chatham": "New Zealand (Chatham Islands, NZ) · 查塔姆群岛",
  "Pacific/Fiji": "Fiji (FJ) · 斐济",
  "Pacific/Guam": "Guam (GU) · 关岛",
  "Pacific/Port_Moresby": "Papua New Guinea (PG) · 巴布亚新几内亚",
  "Pacific/Apia": "Samoa (WS) · 萨摩亚",
  "Pacific/Tongatapu": "Tonga (TO) · 汤加",
  "Pacific/Tahiti": "French Polynesia (PF) · 大溪地",
  "Pacific/Noumea": "New Caledonia (NC) · 新喀里多尼亚",
  "Pacific/Kiritimati": "Kiribati (Line Islands, KI) · 基里巴斯",
  "Indian/Maldives": "Maldives (MV) · 马尔代夫",
  "Indian/Mauritius": "Mauritius (MU) · 毛里求斯",
  "Indian/Antananarivo": "Madagascar (MG) · 马达加斯加",
};

const FALLBACK_IANA_ZONES: string[] = Array.from(
  new Set([
    ...Object.keys(IANA_COUNTRY_HINTS),
    "Africa/Asmara",
    "Africa/Bamako",
    "Africa/Bangui",
    "Africa/Banjul",
    "Africa/Bissau",
    "Africa/Blantyre",
    "Africa/Brazzaville",
    "Africa/Bujumbura",
    "Africa/Ceuta",
    "Africa/Conakry",
    "Africa/Djibouti",
    "Africa/Douala",
    "Africa/El_Aaiun",
    "Africa/Freetown",
    "Africa/Juba",
    "Africa/Kigali",
    "Africa/Libreville",
    "Africa/Lome",
    "Africa/Lubumbashi",
    "Africa/Malabo",
    "Africa/Maseru",
    "Africa/Mbabane",
    "Africa/Mogadishu",
    "Africa/Monrovia",
    "Africa/Ndjamena",
    "Africa/Niamey",
    "Africa/Nouakchott",
    "Africa/Ouagadougou",
    "Africa/Porto-Novo",
    "Africa/Sao_Tome",
    "America/Adak",
    "America/Anguilla",
    "America/Antigua",
    "America/Aruba",
    "America/Bahia",
    "America/Barbados",
    "America/Belem",
    "America/Belize",
    "America/Boa_Vista",
    "America/Boise",
    "America/Cayenne",
    "America/Cayman",
    "America/Chihuahua",
    "America/Cuiaba",
    "America/Curacao",
    "America/Detroit",
    "America/Dominica",
    "America/Fortaleza",
    "America/Grand_Turk",
    "America/Grenada",
    "America/Guadeloupe",
    "America/Guyana",
    "America/Hermosillo",
    "America/Indiana/Indianapolis",
    "America/Iqaluit",
    "America/Juneau",
    "America/Maceio",
    "America/Martinique",
    "America/Mazatlan",
    "America/Merida",
    "America/Monterrey",
    "America/Montserrat",
    "America/Nassau",
    "America/Nome",
    "America/Paramaribo",
    "America/Port-au-Prince",
    "America/Porto_Velho",
    "America/Recife",
    "America/Regina",
    "America/Rio_Branco",
    "America/St_Kitts",
    "America/St_Lucia",
    "America/St_Thomas",
    "America/St_Vincent",
    "America/Whitehorse",
    "Antarctica/Casey",
    "Antarctica/Davis",
    "Antarctica/McMurdo",
    "Antarctica/Palmer",
    "Antarctica/Syowa",
    "Antarctica/Troll",
    "Antarctica/Vostok",
    "Arctic/Longyearbyen",
    "Asia/Aqtau",
    "Asia/Aqtobe",
    "Asia/Barnaul",
    "Asia/Chita",
    "Asia/Choibalsan",
    "Asia/Famagusta",
    "Asia/Gaza",
    "Asia/Hebron",
    "Asia/Hovd",
    "Asia/Irkutsk",
    "Asia/Kamchatka",
    "Asia/Khandyga",
    "Asia/Krasnoyarsk",
    "Asia/Magadan",
    "Asia/Omsk",
    "Asia/Oral",
    "Asia/Pontianak",
    "Asia/Qostanay",
    "Asia/Qyzylorda",
    "Asia/Sakhalin",
    "Asia/Samarkand",
    "Asia/Tomsk",
    "Asia/Yakutsk",
    "Atlantic/Faroe",
    "Atlantic/Madeira",
    "Atlantic/South_Georgia",
    "Atlantic/St_Helena",
    "Atlantic/Stanley",
    "Australia/Broken_Hill",
    "Australia/Eucla",
    "Australia/Lord_Howe",
    "Europe/Astrakhan",
    "Europe/Busingen",
    "Europe/Guernsey",
    "Europe/Isle_of_Man",
    "Europe/Jersey",
    "Europe/Kirov",
    "Europe/Mariehamn",
    "Europe/San_Marino",
    "Europe/Saratov",
    "Europe/Simferopol",
    "Europe/Ulyanovsk",
    "Europe/Vatican",
    "Europe/Volgograd",
    "Indian/Chagos",
    "Indian/Christmas",
    "Indian/Cocos",
    "Indian/Comoro",
    "Indian/Kerguelen",
    "Indian/Mahe",
    "Indian/Mayotte",
    "Indian/Reunion",
    "Pacific/Bougainville",
    "Pacific/Chuuk",
    "Pacific/Easter",
    "Pacific/Efate",
    "Pacific/Fakaofo",
    "Pacific/Funafuti",
    "Pacific/Galapagos",
    "Pacific/Gambier",
    "Pacific/Guadalcanal",
    "Pacific/Kanton",
    "Pacific/Kosrae",
    "Pacific/Kwajalein",
    "Pacific/Majuro",
    "Pacific/Marquesas",
    "Pacific/Midway",
    "Pacific/Nauru",
    "Pacific/Niue",
    "Pacific/Norfolk",
    "Pacific/Pago_Pago",
    "Pacific/Palau",
    "Pacific/Pitcairn",
    "Pacific/Pohnpei",
    "Pacific/Rarotonga",
    "Pacific/Saipan",
    "Pacific/Tarawa",
    "Pacific/Wake",
    "Pacific/Wallis",
  ]),
);

export function formatOffsetMinutes(minutes: number): string {
  if (minutes === 0) return "UTC+00:00";
  const sign = minutes < 0 ? "-" : "+";
  const abs = Math.abs(minutes);
  const hh = String(Math.floor(abs / 60)).padStart(2, "0");
  const mm = String(abs % 60).padStart(2, "0");
  return `UTC${sign}${hh}:${mm}`;
}

export function parseFixedUTCOffsetMinutes(raw: string): number | null {
  const cleaned = raw
    .trim()
    .replace(/\u2212/g, "-")
    .replace(/\s+/g, "")
    .toUpperCase();
  if (
    cleaned === "UTC" ||
    cleaned === "Z" ||
    cleaned === "UCT" ||
    cleaned === "GMT" ||
    cleaned === "ETC/UTC" ||
    cleaned === "ETC/GMT"
  ) {
    return 0;
  }
  const m = cleaned.match(/^(?:UTC|GMT)?([+-])(\d{1,2})(?::?(\d{2}))?$/);
  if (!m) return null;
  const sign = m[1] === "-" ? -1 : 1;
  const h = Number(m[2]);
  const mins = m[3] ? Number(m[3]) : 0;
  if (!Number.isFinite(h) || !Number.isFinite(mins) || mins < 0 || mins > 59) return null;
  const total = sign * (h * 60 + mins);
  if (total < -12 * 60 || total > 14 * 60) return null;
  return total;
}

const shortOffsetFormatterCache = new Map<string, Intl.DateTimeFormat>();
const svFormatterCache = new Map<string, Intl.DateTimeFormat>();
const clockFormatterCache = new Map<string, Intl.DateTimeFormat>();
let cachedSupportedIANAs: string[] | null = null;
const catalogBucketCache = new Map<number, TimezoneEntry[]>();

function getCachedFormatter(
  cache: Map<string, Intl.DateTimeFormat>,
  locale: string,
  optsKey: string,
  options: Intl.DateTimeFormatOptions,
): Intl.DateTimeFormat {
  const key = `${locale}|${optsKey}`;
  let fmt = cache.get(key);
  if (!fmt) {
    fmt = new Intl.DateTimeFormat(locale, options);
    cache.set(key, fmt);
  }
  return fmt;
}

export function getOffsetMinutesAt(tz: string, date = new Date()): number {
  const trimmed = tz.trim();
  if (!trimmed || trimmed.toUpperCase() === "UTC") return 0;
  const fixed = parseFixedUTCOffsetMinutes(trimmed);
  if (fixed !== null) return fixed;

  try {
    const resolvedTz = trimmed.toLowerCase() === "local" ? undefined : trimmed;
    const fmt = getCachedFormatter(shortOffsetFormatterCache, "en-US", resolvedTz ?? "__local__", {
      timeZone: resolvedTz,
      timeZoneName: "shortOffset",
      year: "numeric",
    });
    const parts = fmt.formatToParts(date);
    const zoneName = parts.find((p) => p.type === "timeZoneName")?.value ?? "";
    const parsed = parseFixedUTCOffsetMinutes(zoneName);
    if (parsed !== null) return parsed;
  } catch {
    // Fallback below if shortOffset is unsupported
  }

  try {
    const resolvedTz = trimmed.toLowerCase() === "local" ? undefined : trimmed;
    const fmt = getCachedFormatter(svFormatterCache, "sv-SE", resolvedTz ?? "__local__", {
      timeZone: resolvedTz,
      year: "numeric",
      month: "2-digit",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
      hour12: false,
    });
    const localStr = fmt.format(date);
    const [dPart, tPart] = localStr.split(" ");
    if (dPart && tPart) {
      const asUTC = Date.parse(`${dPart}T${tPart}Z`);
      if (!Number.isNaN(asUTC)) {
        return Math.round((asUTC - date.getTime()) / 60000);
      }
    }
  } catch {
    // Invalid zone
  }
  return 0;
}

export function formatClockInTimezone(
  tz: string,
  date = new Date(),
): { hhmm: string; hhmmss: string; dateTime: string; offsetLabel: string } {
  const effective = tz.trim() || "UTC";
  const offsetMinutes = getOffsetMinutesAt(effective, date);
  const offsetLabel = formatOffsetMinutes(offsetMinutes);

  const fixed = parseFixedUTCOffsetMinutes(effective);
  if (fixed !== null) {
    const shifted = new Date(date.getTime() + fixed * 60000);
    const iso = shifted.toISOString();
    return {
      hhmm: iso.slice(11, 16),
      hhmmss: iso.slice(11, 19),
      dateTime: `${iso.slice(0, 10)} ${iso.slice(11, 16)}`,
      offsetLabel,
    };
  }

  try {
    const resolvedTz = effective.toLowerCase() === "local" ? undefined : effective;
    const fmt = getCachedFormatter(clockFormatterCache, "en-GB", resolvedTz ?? "__local__", {
      timeZone: resolvedTz,
      year: "numeric",
      month: "2-digit",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
      hour12: false,
    });
    const parts = fmt.formatToParts(date);
    const get = (t: string) => parts.find((p) => p.type === t)?.value ?? "00";
    const hh = get("hour") === "24" ? "00" : get("hour");
    const mm = get("minute");
    const ss = get("second");
    return {
      hhmm: `${hh}:${mm}`,
      hhmmss: `${hh}:${mm}:${ss}`,
      dateTime: `${get("year")}-${get("month")}-${get("day")} ${hh}:${mm}`,
      offsetLabel,
    };
  } catch {
    const iso = date.toISOString();
    return {
      hhmm: iso.slice(11, 16),
      hhmmss: iso.slice(11, 19),
      dateTime: `${iso.slice(0, 10)} ${iso.slice(11, 16)}`,
      offsetLabel: "UTC+00:00",
    };
  }
}

export function isPeakWindowActiveClient(
  enabled: boolean,
  startHHMM: string,
  endHHMM: string,
  tz: string,
  now = new Date(),
): boolean {
  if (!enabled) return false;
  const parse = (s: string) => {
    const m = s.trim().match(/^(\d{1,2}):(\d{2})$/);
    if (!m) return null;
    const h = Number(m[1]);
    const min = Number(m[2]);
    if (h < 0 || h > 23 || min < 0 || min > 59) return null;
    return h * 60 + min;
  };
  const sMin = parse(startHHMM);
  const eMin = parse(endHHMM);
  if (sMin === null || eMin === null || sMin === eMin) return false;
  const clock = formatClockInTimezone(tz || "UTC", now);
  const curMin = parse(clock.hhmm);
  if (curMin === null) return false;
  if (sMin < eMin) return curMin >= sMin && curMin < eMin;
  return curMin >= sMin || curMin < eMin;
}

function classifyRegion(iana: string): Exclude<TimezoneRegion, "All"> {
  if (iana.startsWith("Europe/")) return "Europe";
  if (iana.startsWith("Asia/")) return "Asia";
  if (iana.startsWith("America/")) return "Americas";
  if (iana.startsWith("Africa/")) return "Africa";
  if (iana.startsWith("Australia/") || iana.startsWith("Pacific/")) return "Pacific";
  return "Other";
}

function supportedIANAList(): string[] {
  if (cachedSupportedIANAs) return cachedSupportedIANAs;
  try {
    const fn = (Intl as { supportedValuesOf?: (key: string) => string[] }).supportedValuesOf;
    if (typeof fn === "function") {
      const vals = fn("timeZone");
      if (Array.isArray(vals) && vals.length > 0) {
        cachedSupportedIANAs = Array.from(new Set([...vals, ...FALLBACK_IANA_ZONES])).sort();
        return cachedSupportedIANAs;
      }
    }
  } catch {
    // Use fallback below
  }
  cachedSupportedIANAs = [...FALLBACK_IANA_ZONES].sort();
  return cachedSupportedIANAs;
}

export function buildTimezoneCatalog(now = new Date()): TimezoneEntry[] {
  // Bucket to 15-minute intervals so frequent re-renders / clock ticks reuse the catalog in O(1).
  const bucket = Math.floor(now.getTime() / (15 * 60_000));
  const cached = catalogBucketCache.get(bucket);
  if (cached) return cached;

  const entries: TimezoneEntry[] = [];

  // 1. Canonical UTC + all 38 fixed UTC offset zones (UTC-12:00 .. UTC+14:00)
  for (const item of FIXED_UTC_ZONES) {
    const offsetLabel = formatOffsetMinutes(item.offsetMinutes);
    entries.push({
      id: item.id,
      kind: item.id === "UTC" ? "utc" : "offset",
      region: "UTC",
      label: item.id === "UTC" ? "UTC · Coordinated Universal Time" : `${item.id}`,
      countries: item.countries,
      offsetMinutes: item.offsetMinutes,
      offsetLabel,
      searchText: `${item.id} ${offsetLabel} ${item.countries} utc gmt offset fixed`.toLowerCase(),
    });
  }

  // 2. Host/Server Local option
  const localOffset = -now.getTimezoneOffset();
  entries.push({
    id: "Local",
    kind: "system",
    region: "Other",
    label: "Local · Server System Timezone",
    countries: "Uses backend host/container OS timezone · 使用后端系统本地时区",
    offsetMinutes: localOffset,
    offsetLabel: "System",
    searchText: "local system host server default 系统 本地 时区".toLowerCase(),
  });

  // 3. All world IANA timezones across every country & region
  const allIANA = supportedIANAList();
  for (const id of allIANA) {
    if (id === "UTC" || id === "Etc/UTC" || id === "Etc/UCT" || id === "GMT" || id === "Etc/GMT") {
      continue;
    }
    const offsetMinutes = getOffsetMinutesAt(id, now);
    const offsetLabel = formatOffsetMinutes(offsetMinutes);
    const region = classifyRegion(id);
    const city = id.split("/").slice(1).join(" / ").replace(/_/g, " ") || id;
    const hint = IANA_COUNTRY_HINTS[id] ?? "";
    entries.push({
      id,
      kind: "iana",
      region,
      label: `${id} (${offsetLabel})`,
      countries: hint || `${region} · ${city}`,
      offsetMinutes,
      offsetLabel,
      searchText: `${id} ${city} ${region} ${offsetLabel} ${hint}`.toLowerCase(),
    });
  }

  if (catalogBucketCache.size > 4) {
    catalogBucketCache.clear();
  }
  catalogBucketCache.set(bucket, entries);
  return entries;
}

export function getBrowserTimezone(): string {
  try {
    return Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC";
  } catch {
    return "UTC";
  }
}
