//! Static table entries by name. Everything here is computed from [`STATIC`]
//! when the crate is built.
use super::STATIC;

/// No entry.
const NONE: u8 = u8::MAX;

/// Where [`FIRST`] has a name, from its length and its last byte.
const fn place(name: &[u8]) -> usize {
    const PLACES: usize = FIRST.len();
    match name {
        [.., last] => (4 * name.len() + *last as usize) % PLACES,
        [] => 0,
    }
}

const fn equal(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut at = 0;
    while at < a.len() {
        if a[at] != b[at] {
            return false;
        }
        at += 1;
    }
    true
}

/// The first entry of each name. Two names share a place at most: a third
/// one would not compile.
static FIRST: [[u8; 2]; 128] = {
    let mut first = [[NONE; 2]; FIRST.len()];
    let mut entry = 0;
    while entry < STATIC.len() {
        let place = &mut first[place(STATIC[entry].0)];
        let mut at = 0;
        while place[at] != NONE && !equal(STATIC[place[at] as usize].0, STATIC[entry].0) {
            at += 1;
        }
        if place[at] == NONE {
            place[at] = entry as u8;
        }
        entry += 1;
    }
    first
};

/// For each entry the next one with the same name.
static NEXT: [u8; STATIC.len()] = {
    let mut next = [NONE; STATIC.len()];
    let mut entry = 0;
    while entry < STATIC.len() {
        let mut other = entry + 1;
        while other < STATIC.len() && !equal(STATIC[other].0, STATIC[entry].0) {
            other += 1;
        }
        if other < STATIC.len() {
            next[entry] = other as u8;
        }
        entry += 1;
    }
    next
};

/// For each status code from 100 on the entry that has it.
static STATUS: [u8; 500] = {
    let mut entries = [NONE; STATUS.len()];
    let mut entry = name_index(b":status").unwrap() as u8;
    while entry != NONE {
        let (_, [hundreds, tens, ones]) = STATIC[entry as usize] else {
            panic!("a status has three digits");
        };
        let digits = 100 * (*hundreds - b'0') as usize + 10 * (*tens - b'0') as usize;
        entries[digits + (*ones - b'0') as usize - 100] = entry;
        entry = NEXT[entry as usize];
    }
    entries
};

/// The entry of `:status` with this code.
pub(super) fn status(code: u16) -> Option<usize> {
    let entry = *STATUS.get(usize::from(code).checked_sub(100)?)?;
    (entry != NONE).then_some(entry.into())
}

/// The first static entry with this name, for [`named`](super::named) and
/// [`name_ref`](super::name_ref). A name known in advance is looked up when
/// the program is built:
///
/// ```
/// use ruxyd_http3::qpack;
///
/// const SERVER: usize = qpack::name_index(b"server").unwrap();
/// assert_eq!(qpack::STATIC[SERVER], (b"server".as_slice(), b"".as_slice()));
/// ```
pub const fn name_index(name: &[u8]) -> Option<usize> {
    let place = &FIRST[place(name)];
    let mut at = 0;
    while at < place.len() && place[at] != NONE {
        if equal(STATIC[place[at] as usize].0, name) {
            return Some(place[at] as usize);
        }
        at += 1;
    }
    None
}

/// The entry with this value among those from `first` on that have its name.
pub(super) fn exact(first: usize, value: &[u8]) -> Option<usize> {
    let mut entry = first;
    while STATIC[entry].1 != value {
        entry = match NEXT[entry] {
            NONE => return None,
            next => next.into(),
        };
    }
    Some(entry)
}
