//! Expected values supplied by the isolated dashboard job, never by the USB device.
#[derive(Debug, Default)]
pub(super) struct Policy {
    pub ep: bool,
    pub always_uv: bool,
    pub minimum: u8,
    pub mtc: bool,
    pub disabled: Vec<i64>,
}

impl Policy {
    pub fn parse(text: &str) -> Option<Self> {
        let fields = text.split(':').collect::<Vec<_>>();
        let [ep, uv, minimum, mtc, disabled] = fields.as_slice() else {
            return None;
        };
        let flag = |s: &str| match s {
            "0" => Some(false),
            "1" => Some(true),
            _ => None,
        };
        let minimum = minimum.parse().ok()?;
        if !(4..=63).contains(&minimum) {
            return None;
        }
        let mut ids = Vec::new();
        if !disabled.is_empty() {
            for id in disabled.split(',') {
                let alg = id.parse().ok()?;
                if !fidont_pi::metadata::ALL_CRED_ALGS
                    .iter()
                    .any(|v| v.0 == alg)
                    || ids.contains(&alg)
                {
                    return None;
                }
                ids.push(alg);
            }
        }
        Some(Self {
            ep: flag(ep)?,
            always_uv: flag(uv)?,
            minimum,
            mtc: flag(mtc)?,
            disabled: ids,
        })
    }

    pub(super) fn factory(dashboard: bool) -> Self {
        // Dashboard factory profiles disable legacy RS1. The standalone
        // offline fixture has a separate, fixed eight-case inventory.
        Self::parse(if dashboard { "0:0:4:1:-65535" } else { "0:0:4:1:" }).unwrap()
    }

    pub fn selected() -> Self {
        if current() {
            assert_eq!(std::env::var("FIDONT_DASHBOARD_JOB").as_deref(), Ok("1"));
            Self::parse(&std::env::var("FIDONT_EXPECTED_PROFILE").unwrap()).unwrap()
        } else {
            let mut p = Self::factory(std::env::var("FIDONT_DASHBOARD_JOB").as_deref() == Ok("1"));
            if let Ok(minimum) = std::env::var("FIDONT_FACTORY_MIN_PIN_LENGTH") {
                p.minimum = minimum.parse().unwrap();
                assert!((4..=63).contains(&p.minimum));
            }
            p.always_uv = std::env::var("FIDONT_FACTORY_ALWAYS_UV").as_deref() == Ok("true");
            p
        }
    }
}

pub(super) fn current() -> bool {
    std::env::var("FIDONT_TEST_PROFILE").as_deref() == Ok("current")
}

// Read only the checksummed release seed. The caller redirects stdout to a
// private tmpfs store. No active store path or user-supplied file is accepted.
pub(super) fn seed(minimum: &str, always: &str) {
    use std::io::Write;
    use wasefire_store::{Storage, StorageIndex};
    assert!(matches!(
        std::env::var("FIDONT_TEST_PROFILE").as_deref(),
        Ok("current" | "factory")
    ));
    assert_eq!(std::env::var("FIDONT_DASHBOARD_JOB").as_deref(), Ok("1"));
    assert_eq!(std::env::var("FIDONT_FIXTURE").as_deref(), Ok("1"));
    let minimum: u8 = minimum.parse().unwrap();
    assert!((4..=63).contains(&minimum) && matches!(always, "0" | "1"));
    let image = std::fs::read("factory.bin").unwrap();
    let store = policy_store(image, minimum, always == "1");
    let mut out = std::io::stdout().lock();
    let storage = store.storage();
    for page in 0..storage.num_pages() {
        out.write_all(
            &storage
                .read_slice(StorageIndex { page, byte: 0 }, 4096)
                .unwrap(),
        )
        .unwrap();
    }
}

fn policy_store(
    image: Vec<u8>,
    minimum: u8,
    always: bool,
) -> wasefire_store::Store<wasefire_store::BufferStorage> {
    use opensk::api::persist::keys;
    use wasefire_store::{BufferOptions, BufferStorage, Store};
    let options = BufferOptions {
        word_size: 4,
        page_size: 4096,
        max_word_writes: 2,
        max_page_erases: 10_000,
        strict_mode: false,
    };
    let mut store = Store::new(BufferStorage::new(image.into_boxed_slice(), options))
        .map_err(|(e, _)| e)
        .unwrap();
    fidont_pi::env::validate_image(&store).unwrap();
    if minimum != 4 {
        store.insert(keys::MIN_PIN_LENGTH, &[minimum]).unwrap();
    }
    if always {
        store.insert(keys::ALWAYS_UV, &[]).unwrap();
    }
    fidont_pi::env::seal_image(&mut store).unwrap();
    fidont_pi::env::validate_image(&store).unwrap();
    store
}

#[test]
fn changed_policy_reseals_the_disposable_seed() {
    use opensk::api::persist::keys;
    use wasefire_store::{Storage, StorageIndex};
    let original = policy_store(vec![0xff; 32 * 4096], 4, false);
    let mut bytes = vec![];
    for page in 0..32 {
        bytes.extend_from_slice(
            &original
                .storage()
                .read_slice(StorageIndex { page, byte: 0 }, 4096)
                .unwrap(),
        );
    }
    let changed = policy_store(bytes, 8, true);
    assert_eq!(changed.find(keys::MIN_PIN_LENGTH).unwrap(), Some(vec![8]));
    assert_eq!(changed.find(keys::ALWAYS_UV).unwrap(), Some(vec![]));
    fidont_pi::env::validate_image(&changed).unwrap();
}

#[test]
fn profile_bounds_and_flags() {
    for bad in [
        "1:0:3:1:",
        "1:0:64:0:",
        "2:0:4:1:",
        "0:1:4:1:-7,-7",
        "0:0:4:1:42",
    ] {
        assert!(Policy::parse(bad).is_none());
    }
    let p = Policy::parse("1:1:8:0:-35,-59").unwrap();
    assert!(p.ep && p.always_uv && !p.mtc && p.minimum == 8);
    assert_eq!(p.disabled, [-35, -59]);
}
