//! The pass and the fail fixture of each check, as facts and as a zone.

use super::*;

fn facts_mx_elsewhere() -> Facts {
    Facts {
        mx: Ok(vec![vec![ip(STRANGER_4)]]),
        ..passing_facts()
    }
}

fn facts_reverse_ipv4_elsewhere() -> Facts {
    Facts {
        reverse_ipv4: Ok(vec![ip(STRANGER_4)]),
        ..passing_facts()
    }
}

fn facts_reverse_ipv6_elsewhere() -> Facts {
    Facts {
        reverse_ipv6: Ok(vec![ip(STRANGER_6)]),
        ..passing_facts()
    }
}

fn facts_spf_not_pass() -> Facts {
    Facts {
        spf: Ok(false),
        ..passing_facts()
    }
}

fn facts_no_dmarc_record() -> Facts {
    Facts {
        dmarc: Ok(false),
        ..passing_facts()
    }
}

fn facts_listed_by_zen() -> Facts {
    Facts {
        listed: [Ok(true), Ok(false), Ok(false)],
        ..passing_facts()
    }
}

fn facts_listed_by_barracuda() -> Facts {
    Facts {
        listed: [Ok(false), Ok(true), Ok(false)],
        ..passing_facts()
    }
}

fn facts_listed_by_spamcop() -> Facts {
    Facts {
        listed: [Ok(false), Ok(false), Ok(true)],
        ..passing_facts()
    }
}

fn zone_mx_elsewhere() -> FakeDns {
    passing_zone().with("A mx.home.example.", Reply::A(vec![STRANGER_4]))
}

fn zone_reverse_ipv4_elsewhere() -> FakeDns {
    passing_zone().with("A edge.home.example.", Reply::A(vec![STRANGER_4]))
}

fn zone_reverse_ipv6_elsewhere() -> FakeDns {
    passing_zone().with("AAAA edge.home.example.", Reply::Aaaa(vec![STRANGER_6]))
}

fn zone_spf_forbids_the_edge() -> FakeDns {
    passing_zone().with("TXT home.example.", txt("v=spf1 -all"))
}

fn zone_no_dmarc_record() -> FakeDns {
    passing_zone().with("TXT _dmarc.home.example.", Reply::NoData)
}

fn zone_listed_by_zen() -> FakeDns {
    passing_zone().with("A 25.2.0.192.zen.example.", Reply::A(vec!["127.0.0.2"]))
}

fn zone_listed_by_barracuda() -> FakeDns {
    passing_zone().with(
        "A 25.2.0.192.barracuda.example.",
        Reply::A(vec!["127.0.0.2"]),
    )
}

fn zone_listed_by_spamcop() -> FakeDns {
    passing_zone().with("A 25.2.0.192.spamcop.example.", Reply::A(vec!["127.0.0.2"]))
}

#[test]
fn each_check_passes_and_fails_on_its_facts() {
    let options = passing_options();
    assert_eq!(judged(&options, &passing_facts()), PASSING);
    for (facts, line, text) in [
        (facts_mx_elsewhere(), MX, MX_FAILS),
        (facts_reverse_ipv4_elsewhere(), REVERSE_4, REVERSE_4_FAILS),
        (facts_reverse_ipv6_elsewhere(), REVERSE_6, REVERSE_6_FAILS),
        (facts_spf_not_pass(), SPF, SPF_FAILS),
        (facts_no_dmarc_record(), DMARC, DMARC_FAILS),
        (facts_listed_by_zen(), ZEN, ZEN_FAILS),
        (facts_listed_by_barracuda(), BARRACUDA, BARRACUDA_FAILS),
        (facts_listed_by_spamcop(), SPAMCOP, SPAMCOP_FAILS),
    ] {
        assert_changes(&judged(&options, &facts), &[(line, text)]);
    }
}

#[test]
fn each_check_passes_and_fails_in_a_zone() {
    let words = "doctor --domain Home.Example --edge-ipv4 192.0.2.25 --edge-ipv6 2001:db8::25 \
        --resolver 192.0.2.53 --dnsbl-zen zen.example --dnsbl-barracuda barracuda.example \
        --dnsbl-spamcop spamcop.example";
    let Ok(Command::Doctor(options)) = parse(words.split_whitespace().map(Into::into)) else {
        panic!("the command line is right");
    };
    assert_eq!(report(&options, &passing_zone()), PASSING);
    for (zone, line, text) in [
        (zone_mx_elsewhere(), MX, MX_FAILS),
        (zone_reverse_ipv4_elsewhere(), REVERSE_4, REVERSE_4_FAILS),
        (zone_reverse_ipv6_elsewhere(), REVERSE_6, REVERSE_6_FAILS),
        (zone_spf_forbids_the_edge(), SPF, SPF_FAILS),
        (zone_no_dmarc_record(), DMARC, DMARC_FAILS),
        (zone_listed_by_zen(), ZEN, ZEN_FAILS),
        (zone_listed_by_barracuda(), BARRACUDA, BARRACUDA_FAILS),
        (zone_listed_by_spamcop(), SPAMCOP, SPAMCOP_FAILS),
    ] {
        assert_changes(&report(&options, &zone), &[(line, text)]);
    }
}
