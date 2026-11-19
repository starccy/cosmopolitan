#include "libc/intrin/atomic.h"
#include "libc/calls/nttimezone.internal.h"
#include "libc/macros.h"
#include "libc/nt/time.h"

// windows names a zone after its registry key, "China Standard Time".
// this is cldr's windowsZones table (the territory 001 row of each key),
// with the zones tzdata has since renamed spelled the way the files in
// usr/share/zoneinfo are
static const struct {
  const char *key;
  const char *zone;
} kNtZones[] = {
    {"Afghanistan Standard Time", "Asia/Kabul"},
    {"Alaskan Standard Time", "America/Anchorage"},
    {"Aleutian Standard Time", "America/Adak"},
    {"Altai Standard Time", "Asia/Barnaul"},
    {"Arabian Standard Time", "Asia/Dubai"},
    {"Arabic Standard Time", "Asia/Baghdad"},
    {"Arab Standard Time", "Asia/Riyadh"},
    {"Argentina Standard Time", "America/Argentina/Buenos_Aires"},
    {"Astrakhan Standard Time", "Europe/Astrakhan"},
    {"Atlantic Standard Time", "America/Halifax"},
    {"AUS Central Standard Time", "Australia/Darwin"},
    {"Aus Central W. Standard Time", "Australia/Eucla"},
    {"AUS Eastern Standard Time", "Australia/Sydney"},
    {"Azerbaijan Standard Time", "Asia/Baku"},
    {"Azores Standard Time", "Atlantic/Azores"},
    {"Bahia Standard Time", "America/Bahia"},
    {"Bangladesh Standard Time", "Asia/Dhaka"},
    {"Belarus Standard Time", "Europe/Minsk"},
    {"Bougainville Standard Time", "Pacific/Bougainville"},
    {"Canada Central Standard Time", "America/Regina"},
    {"Cape Verde Standard Time", "Atlantic/Cape_Verde"},
    {"Caucasus Standard Time", "Asia/Yerevan"},
    {"Cen. Australia Standard Time", "Australia/Adelaide"},
    {"Central America Standard Time", "America/Guatemala"},
    {"Central Asia Standard Time", "Asia/Almaty"},
    {"Central Brazilian Standard Time", "America/Cuiaba"},
    {"Central European Standard Time", "Europe/Warsaw"},
    {"Central Europe Standard Time", "Europe/Budapest"},
    {"Central Pacific Standard Time", "Pacific/Guadalcanal"},
    {"Central Standard Time", "America/Chicago"},
    {"Central Standard Time (Mexico)", "America/Mexico_City"},
    {"Chatham Islands Standard Time", "Pacific/Chatham"},
    {"China Standard Time", "Asia/Shanghai"},
    {"Cuba Standard Time", "America/Havana"},
    {"Dateline Standard Time", "Etc/GMT+12"},
    {"E. Africa Standard Time", "Africa/Nairobi"},
    {"Easter Island Standard Time", "Pacific/Easter"},
    {"Eastern Standard Time", "America/New_York"},
    {"Eastern Standard Time (Mexico)", "America/Cancun"},
    {"E. Australia Standard Time", "Australia/Brisbane"},
    {"E. Europe Standard Time", "Europe/Chisinau"},
    {"Egypt Standard Time", "Africa/Cairo"},
    {"Ekaterinburg Standard Time", "Asia/Yekaterinburg"},
    {"E. South America Standard Time", "America/Sao_Paulo"},
    {"Fiji Standard Time", "Pacific/Fiji"},
    {"FLE Standard Time", "Europe/Kyiv"},
    {"Georgian Standard Time", "Asia/Tbilisi"},
    {"GMT Standard Time", "Europe/London"},
    {"Greenland Standard Time", "America/Nuuk"},
    {"Greenwich Standard Time", "Africa/Abidjan"},
    {"GTB Standard Time", "Europe/Bucharest"},
    {"Haiti Standard Time", "America/Port-au-Prince"},
    {"Hawaiian Standard Time", "Pacific/Honolulu"},
    {"India Standard Time", "Asia/Kolkata"},
    {"Iran Standard Time", "Asia/Tehran"},
    {"Israel Standard Time", "Asia/Jerusalem"},
    {"Jordan Standard Time", "Asia/Amman"},
    {"Kaliningrad Standard Time", "Europe/Kaliningrad"},
    {"Korea Standard Time", "Asia/Seoul"},
    {"Libya Standard Time", "Africa/Tripoli"},
    {"Line Islands Standard Time", "Pacific/Kiritimati"},
    {"Lord Howe Standard Time", "Australia/Lord_Howe"},
    {"Magadan Standard Time", "Asia/Magadan"},
    {"Magallanes Standard Time", "America/Punta_Arenas"},
    {"Marquesas Standard Time", "Pacific/Marquesas"},
    {"Mauritius Standard Time", "Indian/Mauritius"},
    {"Middle East Standard Time", "Asia/Beirut"},
    {"Montevideo Standard Time", "America/Montevideo"},
    {"Morocco Standard Time", "Africa/Casablanca"},
    {"Mountain Standard Time", "America/Denver"},
    {"Mountain Standard Time (Mexico)", "America/Chihuahua"},
    {"Myanmar Standard Time", "Asia/Yangon"},
    {"Namibia Standard Time", "Africa/Windhoek"},
    {"N. Central Asia Standard Time", "Asia/Novosibirsk"},
    {"Nepal Standard Time", "Asia/Kathmandu"},
    {"Newfoundland Standard Time", "America/St_Johns"},
    {"New Zealand Standard Time", "Pacific/Auckland"},
    {"Norfolk Standard Time", "Pacific/Norfolk"},
    {"North Asia East Standard Time", "Asia/Irkutsk"},
    {"North Asia Standard Time", "Asia/Krasnoyarsk"},
    {"North Korea Standard Time", "Asia/Pyongyang"},
    {"Omsk Standard Time", "Asia/Omsk"},
    {"Pacific SA Standard Time", "America/Santiago"},
    {"Pacific Standard Time", "America/Los_Angeles"},
    {"Pacific Standard Time (Mexico)", "America/Tijuana"},
    {"Pakistan Standard Time", "Asia/Karachi"},
    {"Paraguay Standard Time", "America/Asuncion"},
    {"Qyzylorda Standard Time", "Asia/Qyzylorda"},
    {"Romance Standard Time", "Europe/Paris"},
    {"Russian Standard Time", "Europe/Moscow"},
    {"Russia Time Zone 10", "Asia/Srednekolymsk"},
    {"Russia Time Zone 11", "Asia/Kamchatka"},
    {"Russia Time Zone 3", "Europe/Samara"},
    {"SA Eastern Standard Time", "America/Cayenne"},
    {"Saint Pierre Standard Time", "America/Miquelon"},
    {"Sakhalin Standard Time", "Asia/Sakhalin"},
    {"Samoa Standard Time", "Pacific/Apia"},
    {"Sao Tome Standard Time", "Africa/Sao_Tome"},
    {"SA Pacific Standard Time", "America/Bogota"},
    {"Saratov Standard Time", "Europe/Saratov"},
    {"SA Western Standard Time", "America/La_Paz"},
    {"SE Asia Standard Time", "Asia/Bangkok"},
    {"Singapore Standard Time", "Asia/Singapore"},
    {"South Africa Standard Time", "Africa/Johannesburg"},
    {"South Sudan Standard Time", "Africa/Juba"},
    {"Sri Lanka Standard Time", "Asia/Colombo"},
    {"Sudan Standard Time", "Africa/Khartoum"},
    {"Syria Standard Time", "Asia/Damascus"},
    {"Taipei Standard Time", "Asia/Taipei"},
    {"Tasmania Standard Time", "Australia/Hobart"},
    {"Tocantins Standard Time", "America/Araguaina"},
    {"Tokyo Standard Time", "Asia/Tokyo"},
    {"Tomsk Standard Time", "Asia/Tomsk"},
    {"Tonga Standard Time", "Pacific/Tongatapu"},
    {"Transbaikal Standard Time", "Asia/Chita"},
    {"Turkey Standard Time", "Europe/Istanbul"},
    {"Turks And Caicos Standard Time", "America/Grand_Turk"},
    {"Ulaanbaatar Standard Time", "Asia/Ulaanbaatar"},
    {"US Eastern Standard Time", "America/Indiana/Indianapolis"},
    {"US Mountain Standard Time", "America/Phoenix"},
    {"UTC-02", "Etc/GMT+2"},
    {"UTC-08", "Etc/GMT+8"},
    {"UTC-09", "Etc/GMT+9"},
    {"UTC-11", "Etc/GMT+11"},
    {"UTC+12", "Etc/GMT-12"},
    {"UTC+13", "Etc/GMT-13"},
    {"UTC", "Etc/UTC"},
    {"Venezuela Standard Time", "America/Caracas"},
    {"Vladivostok Standard Time", "Asia/Vladivostok"},
    {"Volgograd Standard Time", "Europe/Volgograd"},
    {"W. Australia Standard Time", "Australia/Perth"},
    {"W. Central Africa Standard Time", "Africa/Lagos"},
    {"West Asia Standard Time", "Asia/Tashkent"},
    {"West Bank Standard Time", "Asia/Hebron"},
    {"West Pacific Standard Time", "Pacific/Port_Moresby"},
    {"W. Europe Standard Time", "Europe/Berlin"},
    {"W. Mongolia Standard Time", "Asia/Hovd"},
    {"Yakutsk Standard Time", "Asia/Yakutsk"},
    {"Yukon Standard Time", "America/Whitehorse"},
};

static textwindows bool eq168(const char16_t *w, const char *s) {
  for (; *w && *s; ++w, ++s)
    if (*w != (unsigned char)*s)
      return false;
  return !*w && !*s;
}

static textwindows const char *lookup(const char16_t *key) {
  for (size_t i = 0; i < ARRAYLEN(kNtZones); ++i)
    if (eq168(key, kNtZones[i].key))
      return kNtZones[i].zone;
  return 0;
}

textwindows const char *__nt_zone_name(void) {
  static const char kNone[1];
  static _Atomic(const char *) cached;
  const char *zone = atomic_load_explicit(&cached, memory_order_relaxed);
  if (!zone) {
    struct NtDynamicTimeZoneInformation tzi;
    zone = kNone;
    if (GetDynamicTimeZoneInformation(&tzi) != -1u) {
      // the key name is english on every install; StandardName is the
      // display string, in the user's language
      const char *z = lookup(tzi.TimeZoneKeyName);
      if (!z)
        z = lookup(tzi.StandardName);
      if (z)
        zone = z;
    }
    atomic_store_explicit(&cached, zone, memory_order_relaxed);
  }
  return zone == kNone ? 0 : zone;
}

static textwindows char *put_int(char *p, unsigned v) {
  char tmp[10];
  int n = 0;
  do
    tmp[n++] = '0' + v % 10;
  while ((v /= 10));
  while (n)
    *p++ = tmp[--n];
  return p;
}

static textwindows char *put_2(char *p, unsigned v) {
  *p++ = '0' + v / 10 % 10;
  *p++ = '0' + v % 10;
  return p;
}

// "<+08>" or "<+0530>": the offset east of utc, as its own name
static textwindows char *put_name(char *p, int east) {
  unsigned a = east < 0 ? -east : east;
  *p++ = '<';
  *p++ = east < 0 ? '-' : '+';
  p = put_2(p, a / 60);
  if (a % 60)
    p = put_2(p, a % 60);
  *p++ = '>';
  return p;
}

// the offset the posix way, positive west of utc: "-8", "5:30", "0"
static textwindows char *put_offset(char *p, int east) {
  unsigned a = east < 0 ? -east : east;
  if (east > 0)
    *p++ = '-';
  p = put_int(p, a / 60);
  if (a % 60) {
    *p++ = ':';
    p = put_2(p, a % 60);
  }
  return p;
}

static textwindows bool rule_ok(const struct NtSystemTime *d) {
  if (d->wMonth < 1 || d->wMonth > 12 || d->wDayOfWeek > 6)
    return false;
  if (d->wYear)
    return d->wDay >= 1 && d->wDay <= 31;
  return d->wDay >= 1 && d->wDay <= 5;
}

// ",M3.2.0/2:30" from a windows transition date: the month, the week of
// the month (5 is the last one), the weekday, and the local time it
// happens at, which posix takes as 02:00 when left out
static textwindows char *put_rule(char *p, const struct NtSystemTime *d) {
  *p++ = ',';
  if (d->wYear) {
    // a date fixed to one year; its day of the year, counted the posix
    // way with february 29th skipped
    static const unsigned short days[] = {0,   31,  59,  90,  120, 151,
                                          181, 212, 243, 273, 304, 334};
    *p++ = 'J';
    p = put_int(p, days[d->wMonth - 1] + d->wDay);
  } else {
    *p++ = 'M';
    p = put_int(p, d->wMonth);
    *p++ = '.';
    p = put_int(p, d->wDay);
    *p++ = '.';
    p = put_int(p, d->wDayOfWeek);
  }
  if (d->wHour != 2 || d->wMinute || d->wSecond) {
    *p++ = '/';
    p = put_int(p, d->wHour);
    if (d->wMinute || d->wSecond) {
      *p++ = ':';
      p = put_2(p, d->wMinute);
      if (d->wSecond) {
        *p++ = ':';
        p = put_2(p, d->wSecond);
      }
    }
  }
  return p;
}

textwindows char *__nt_zone_posix_of(
    const struct NtDynamicTimeZoneInformation *tzi, char *buf) {
  char *p = buf;
  int std = -(tzi->Bias + tzi->StandardBias);
  int dst = -(tzi->Bias + tzi->DaylightBias);
  p = put_name(p, std);
  p = put_offset(p, std);
  if (!tzi->DynamicDaylightTimeDisabled && rule_ok(&tzi->DaylightDate) &&
      rule_ok(&tzi->StandardDate)) {
    p = put_name(p, dst);
    p = put_offset(p, dst);
    p = put_rule(p, &tzi->DaylightDate);
    p = put_rule(p, &tzi->StandardDate);
  }
  *p = 0;
  return buf;
}

textwindows char *__nt_zone_posix(char *buf) {
  struct NtDynamicTimeZoneInformation tzi;
  if (GetDynamicTimeZoneInformation(&tzi) == -1u)
    return 0;
  return __nt_zone_posix_of(&tzi, buf);
}
