/// Authoritative Windows region / GeoId descriptor for an ISO-3166 country code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CountryRegionSpec {
    pub country_code: &'static str,
    pub geo_nation_id: u32,
    pub country_name: &'static str,
    pub locale_name: &'static str,
    pub s_language: &'static str,
    pub locale_hex: &'static str,
}

const KNOWN_COUNTRY_REGIONS: &[CountryRegionSpec] = &[
    CountryRegionSpec {
        country_code: "US",
        geo_nation_id: 244,
        country_name: "United States",
        locale_name: "en-US",
        s_language: "ENU",
        locale_hex: "00000409",
    },
    CountryRegionSpec {
        country_code: "CN",
        geo_nation_id: 45,
        country_name: "China",
        locale_name: "zh-CN",
        s_language: "CHS",
        locale_hex: "00000804",
    },
    CountryRegionSpec {
        country_code: "JP",
        geo_nation_id: 122,
        country_name: "Japan",
        locale_name: "ja-JP",
        s_language: "JPN",
        locale_hex: "00000411",
    },
    CountryRegionSpec {
        country_code: "GB",
        geo_nation_id: 242,
        country_name: "United Kingdom",
        locale_name: "en-GB",
        s_language: "ENG",
        locale_hex: "00000809",
    },
    CountryRegionSpec {
        country_code: "SG",
        geo_nation_id: 215,
        country_name: "Singapore",
        locale_name: "en-SG",
        s_language: "ENE",
        locale_hex: "00004809",
    },
    CountryRegionSpec {
        country_code: "HK",
        geo_nation_id: 104,
        country_name: "Hong Kong SAR",
        locale_name: "zh-HK",
        s_language: "ZHH",
        locale_hex: "00000C04",
    },
    CountryRegionSpec {
        country_code: "TW",
        geo_nation_id: 237,
        country_name: "Taiwan",
        locale_name: "zh-TW",
        s_language: "CHT",
        locale_hex: "00000404",
    },
    CountryRegionSpec {
        country_code: "DE",
        geo_nation_id: 94,
        country_name: "Germany",
        locale_name: "de-DE",
        s_language: "DEU",
        locale_hex: "00000407",
    },
    CountryRegionSpec {
        country_code: "FR",
        geo_nation_id: 84,
        country_name: "France",
        locale_name: "fr-FR",
        s_language: "FRA",
        locale_hex: "0000040C",
    },
    CountryRegionSpec {
        country_code: "CA",
        geo_nation_id: 39,
        country_name: "Canada",
        locale_name: "en-CA",
        s_language: "ENC",
        locale_hex: "00001009",
    },
    CountryRegionSpec {
        country_code: "AU",
        geo_nation_id: 12,
        country_name: "Australia",
        locale_name: "en-AU",
        s_language: "ENA",
        locale_hex: "00000C09",
    },
    CountryRegionSpec {
        country_code: "KR",
        geo_nation_id: 134,
        country_name: "Korea",
        locale_name: "ko-KR",
        s_language: "KOR",
        locale_hex: "00000412",
    },
    CountryRegionSpec {
        country_code: "NL",
        geo_nation_id: 176,
        country_name: "Netherlands",
        locale_name: "nl-NL",
        s_language: "NLD",
        locale_hex: "00000413",
    },
    CountryRegionSpec {
        country_code: "IN",
        geo_nation_id: 113,
        country_name: "India",
        locale_name: "en-IN",
        s_language: "ENN",
        locale_hex: "00004009",
    },
    CountryRegionSpec {
        country_code: "BR",
        geo_nation_id: 32,
        country_name: "Brazil",
        locale_name: "pt-BR",
        s_language: "PTB",
        locale_hex: "00000416",
    },
];

/// Owned country/region metadata resolved from Win32 Globalization (`EnumSystemGeoID` + `GetGeoInfoW`)
/// and supplemented by built-in `KNOWN_COUNTRY_REGIONS` locale triplets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CountryRegionInfo {
    pub country_code: String,
    pub geo_nation_id: u32,
    pub country_name: String,
    pub locale_name: String,
    pub s_language: String,
    pub locale_hex: String,
}

fn query_geo_str(geoid: i32, geo_type: i32) -> Option<String> {
    use windows_sys::Win32::Globalization::GetGeoInfoW;
    let mut buf = [0u16; 128];
    // SAFETY: valid writable UTF-16 buffer for Win32 `GetGeoInfoW`.
    let n = unsafe { GetGeoInfoW(geoid, geo_type, buf.as_mut_ptr(), buf.len() as i32, 0) };
    if n <= 0 {
        return None;
    }
    let len = (n as usize).min(buf.len());
    let s = String::from_utf16_lossy(&buf[..len])
        .trim_end_matches('\0')
        .trim()
        .to_owned();
    (!s.is_empty()).then_some(s)
}

fn cached_win32_geo_table() -> &'static Vec<(String, u32, String)> {
    use std::sync::{Mutex, OnceLock};
    use windows_sys::Win32::Globalization::{
        EnumSystemGeoID, GEO_FRIENDLYNAME, GEO_ISO2, GEOCLASS_NATION,
    };

    static COLLECTOR: Mutex<Vec<(String, u32, String)>> = Mutex::new(Vec::new());
    static TABLE: OnceLock<Vec<(String, u32, String)>> = OnceLock::new();

    /// # Safety
    /// Win32 `EnumSystemGeoID` callback invoked synchronously while `cached_win32_geo_table` runs.
    unsafe extern "system" fn geo_enum_cb(geoid: i32) -> i32 {
        if geoid > 0
            && let Some(iso2) = query_geo_str(geoid, GEO_ISO2)
        {
            let name = query_geo_str(geoid, GEO_FRIENDLYNAME).unwrap_or_else(|| iso2.clone());
            if let Ok(mut guard) = COLLECTOR.lock() {
                guard.push((iso2.to_ascii_uppercase(), geoid as u32, name));
            }
        }
        1
    }

    TABLE.get_or_init(|| {
        if let Ok(mut guard) = COLLECTOR.lock() {
            guard.clear();
        }
        // SAFETY: enumerates national GeoIDs via synchronous callback on current thread.
        unsafe {
            let _ = EnumSystemGeoID(GEOCLASS_NATION as u32, 0, Some(geo_enum_cb));
        }
        COLLECTOR
            .lock()
            .map(|mut g| std::mem::take(&mut *g))
            .unwrap_or_default()
    })
}

/// Resolve any ISO-3166 alpha-2 country code (`US`, `JP`, `SG`, ...) to its Windows `GeoID` via Win32 Globalization APIs.
#[must_use]
pub fn resolve_country_geo_id_win32(cc: &str) -> Option<u32> {
    let clean = cc.trim().to_ascii_uppercase();
    if clean.is_empty() {
        return None;
    }
    cached_win32_geo_table()
        .iter()
        .find(|(code, _, _)| code == &clean)
        .map(|(_, id, _)| *id)
        .or_else(|| country_code_to_region_info(&clean).map(|r| r.geo_nation_id))
}

/// Resolve region metadata dynamically across all ISO-3166 countries using Win32 `EnumSystemGeoID` + locale fallback.
#[must_use]
pub fn resolve_country_region_info(cc: &str) -> Option<CountryRegionInfo> {
    let clean = cc.trim().to_ascii_uppercase();
    if clean.is_empty() {
        return None;
    }
    let static_hit = country_code_to_region_info(&clean);
    let win32_hit = cached_win32_geo_table()
        .iter()
        .find(|(code, _, _)| code == &clean);
    match (win32_hit, static_hit) {
        (Some((_, gid, cname)), Some(st)) => Some(CountryRegionInfo {
            country_code: clean,
            geo_nation_id: *gid,
            country_name: if cname.is_empty() {
                st.country_name.to_owned()
            } else {
                cname.clone()
            },
            locale_name: st.locale_name.to_owned(),
            s_language: st.s_language.to_owned(),
            locale_hex: st.locale_hex.to_owned(),
        }),
        (Some((_, gid, cname)), None) => Some(CountryRegionInfo {
            country_code: clean,
            geo_nation_id: *gid,
            country_name: cname.clone(),
            locale_name: "en-US".to_owned(),
            s_language: "ENU".to_owned(),
            locale_hex: "00000409".to_owned(),
        }),
        (None, Some(st)) => Some(CountryRegionInfo {
            country_code: st.country_code.to_owned(),
            geo_nation_id: st.geo_nation_id,
            country_name: st.country_name.to_owned(),
            locale_name: st.locale_name.to_owned(),
            s_language: st.s_language.to_owned(),
            locale_hex: st.locale_hex.to_owned(),
        }),
        (None, None) => None,
    }
}

/// Map an ISO-3166 alpha-2 country code (`US`, `JP`, `GB`, ...) to Windows GeoID & Locale metadata.
#[must_use]
pub fn country_code_to_region_info(cc: &str) -> Option<&'static CountryRegionSpec> {
    let clean = cc.trim();
    if clean.is_empty() {
        return None;
    }
    KNOWN_COUNTRY_REGIONS
        .iter()
        .find(|r| r.country_code.eq_ignore_ascii_case(clean))
}
