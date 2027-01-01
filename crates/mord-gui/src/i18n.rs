//! Official `dioxus-i18n` (Project Fluent `.ftl`) integration for Mord.
//!
//! Supported locales:
//! - English (`en-US`, LTR — fallback)
//! - Simplified Chinese (`zh-CN`, LTR)
//! - Arabic (`ar-SA`, RTL)
//! - Hindi (`hi-IN`, LTR)
//! - Russian (`ru-RU`, LTR)
//! - Portuguese (`pt-BR`, LTR)

use dioxus_i18n::prelude::*;
use mord_core::AppLanguage;
use unic_langid::{LanguageIdentifier, langid};

pub const FTL_EN: &str = include_str!("../assets/i18n/en-US.ftl");
pub const FTL_ZH: &str = include_str!("../assets/i18n/zh-CN.ftl");
pub const FTL_AR: &str = include_str!("../assets/i18n/ar-SA.ftl");
pub const FTL_HI: &str = include_str!("../assets/i18n/hi-IN.ftl");
pub const FTL_RU: &str = include_str!("../assets/i18n/ru-RU.ftl");
pub const FTL_PT: &str = include_str!("../assets/i18n/pt-BR.ftl");

pub fn lang_to_id(lang: AppLanguage) -> LanguageIdentifier {
    match lang {
        AppLanguage::En => langid!("en-US"),
        AppLanguage::Zh => langid!("zh-CN"),
        AppLanguage::Ar => langid!("ar-SA"),
        AppLanguage::Hi => langid!("hi-IN"),
        AppLanguage::Ru => langid!("ru-RU"),
        AppLanguage::Pt => langid!("pt-BR"),
    }
}

pub fn id_to_lang(id: &LanguageIdentifier) -> AppLanguage {
    AppLanguage::from_code(id.language.as_str())
}

pub fn build_i18n_config(initial: AppLanguage) -> I18nConfig {
    I18nConfig::new(lang_to_id(initial))
        .with_locale((langid!("en-US"), FTL_EN))
        .with_locale((langid!("zh-CN"), FTL_ZH))
        .with_locale((langid!("ar-SA"), FTL_AR))
        .with_locale((langid!("hi-IN"), FTL_HI))
        .with_locale((langid!("ru-RU"), FTL_RU))
        .with_locale((langid!("pt-BR"), FTL_PT))
        .with_fallback(langid!("en-US"))
}

/// Initialize the root `dioxus-i18n` provider with all 6 bundled Fluent locales.
pub fn init_i18n(initial: AppLanguage) -> I18n {
    use_init_i18n(move || build_i18n_config(initial))
}

/// Read the active [`AppLanguage`] from the `dioxus-i18n` context.
pub fn current_language() -> AppLanguage {
    id_to_lang(&i18n().language())
}

#[cfg(test)]
mod tests {
    use super::*;
    use dioxus_i18n::fluent::{FluentBundle, FluentResource};
    use std::collections::BTreeSet;

    fn extract_en_keys(ftl: &str) -> BTreeSet<String> {
        ftl.lines()
            .filter_map(|line| {
                let first = line.chars().next()?;
                if !first.is_ascii_alphabetic() {
                    return None;
                }
                let (key, _) = line.split_once('=')?;
                Some(key.trim().to_string())
            })
            .collect()
    }

    #[test]
    fn test_all_six_fluent_locales_parse_and_match_en_keys() {
        let en_keys = extract_en_keys(FTL_EN);
        assert!(en_keys.len() >= 100, "expected rich en-US.ftl message catalog");

        for (lang, name, ftl) in [
            (AppLanguage::En, "en-US.ftl", FTL_EN),
            (AppLanguage::Zh, "zh-CN.ftl", FTL_ZH),
            (AppLanguage::Ar, "ar-SA.ftl", FTL_AR),
            (AppLanguage::Hi, "hi-IN.ftl", FTL_HI),
            (AppLanguage::Ru, "ru-RU.ftl", FTL_RU),
            (AppLanguage::Pt, "pt-BR.ftl", FTL_PT),
        ] {
            let res = FluentResource::try_new(ftl.to_string())
                .unwrap_or_else(|(_, errs)| panic!("Fluent syntax error in {name}: {errs:?}"));
            let mut bundle = FluentBundle::new(vec![lang_to_id(lang)]);
            bundle
                .add_resource(res)
                .unwrap_or_else(|errs| panic!("duplicate/invalid entry in {name}: {errs:?}"));

            let missing: Vec<&String> = en_keys
                .iter()
                .filter(|k| !bundle.has_message(k))
                .collect();
            assert!(
                missing.is_empty(),
                "{name} is missing Fluent keys: {missing:?}"
            );
        }
    }
}
