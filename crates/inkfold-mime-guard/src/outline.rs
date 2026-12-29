use crate::{
    Budget, Limits, Refusal,
    budget::{PART_BYTES, count},
};

/// One part, by its number in the library's table, and where it stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Place {
    pub(crate) id: usize,
    /// How many containers enclose it.
    pub(crate) depth: usize,
    /// The index of its container in the outline.
    pub(crate) container: Option<usize>,
}

/// Lists every part that can be reached from part 0, a container before what it holds.
///
/// `total` is the size of the library's table, and `contents` adds the parts directly inside one part
/// to a list. The answers of `contents` are not trusted: a part that is reached twice, as in a cycle
/// (CVE-2026-26312), is refused, and so is one that is never reached, which would escape the limits.
pub(crate) fn outline(
    total: usize,
    contents: impl Fn(usize, &mut Vec<usize>),
    limits: &Limits,
    budget: &mut Budget,
) -> Result<Vec<Place>, Refusal> {
    if total > limits.parts {
        return Err(Refusal::TooManyParts);
    }
    budget.hold_items(total)?;
    budget.hold_bytes(count(total).saturating_mul(PART_BYTES))?;
    let mut visited = vec![false; total];
    let mut places = Vec::with_capacity(total);
    let mut waiting = vec![Place {
        id: 0,
        depth: 0,
        container: None,
    }];
    let mut inside = Vec::new();
    while let Some(place) = waiting.pop() {
        match visited.get_mut(place.id) {
            Some(seen) if !*seen => *seen = true,
            _ => return Err(Refusal::StructureUnreadable),
        }
        budget.reach_depth(place.depth)?;
        let index = places.len();
        places.push(place);
        inside.clear();
        contents(place.id, &mut inside);
        if inside.is_empty() {
            continue;
        }
        let depth = place.depth.saturating_add(1);
        if depth > limits.depth {
            return Err(Refusal::TooDeep);
        }
        budget.hold_items(inside.len())?;
        waiting.extend(inside.iter().rev().map(|&id| Place {
            id,
            depth,
            container: Some(index),
        }));
    }
    if places.len() == total {
        Ok(places)
    } else {
        Err(Refusal::StructureUnreadable)
    }
}

#[cfg(test)]
mod tests {
    use super::{Place, outline};
    use crate::{Budget, Limits, Refusal};

    /// The outline of a made-up table, where `table[id]` lists the parts inside part `id`.
    fn of(table: &[&[usize]]) -> Result<Vec<Place>, Refusal> {
        let limits = Limits::default();
        outline(
            table.len(),
            |id, inside| inside.extend_from_slice(table[id]),
            &limits,
            &mut Budget::for_limits(&limits),
        )
    }

    #[test]
    fn a_container_comes_before_what_it_holds() {
        let places = of(&[&[1, 3], &[2], &[], &[]]).expect("a sound table");
        let seen: Vec<_> = places
            .iter()
            .map(|place| (place.id, place.depth, place.container))
            .collect();
        assert_eq!(
            seen,
            [
                (0, 0, None),
                (1, 1, Some(0)),
                (2, 2, Some(1)),
                (3, 1, Some(0))
            ]
        );
    }

    #[test]
    fn inv_5_a_cycle_is_refused() {
        for table in [&[&[0][..]][..], &[&[1], &[0]], &[&[1], &[2], &[1]]] {
            assert_eq!(of(table), Err(Refusal::StructureUnreadable));
        }
    }

    #[test]
    fn a_part_in_two_containers_is_refused() {
        assert_eq!(
            of(&[&[1, 2], &[3], &[3], &[]]),
            Err(Refusal::StructureUnreadable)
        );
    }

    #[test]
    fn a_part_that_is_unreachable_or_unknown_is_refused() {
        assert_eq!(of(&[&[1], &[], &[]]), Err(Refusal::StructureUnreadable));
        assert_eq!(of(&[&[7]]), Err(Refusal::StructureUnreadable));
        assert_eq!(of(&[]), Err(Refusal::StructureUnreadable));
    }

    #[test]
    fn inv_5_a_table_beyond_the_limits_is_refused_even_if_the_library_lets_it_through() {
        let chain: Vec<Vec<usize>> = (1..=12)
            .map(|next| if next < 12 { vec![next] } else { vec![] })
            .collect();
        let chain: Vec<&[usize]> = chain.iter().map(Vec::as_slice).collect();
        assert_eq!(of(&chain), Err(Refusal::TooDeep));
        assert_eq!(of(&[&[][..]; 501]), Err(Refusal::TooManyParts));
    }
}
