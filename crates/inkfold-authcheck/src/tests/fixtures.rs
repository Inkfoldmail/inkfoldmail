//! Fields the library's signer will not write, made with `openssl` over the canonical bytes. Each goes in
//! front of `PLAIN`. `NO_ALGORITHM` is signed with the RSA key printed in RFC 8463, A.1; the others with
//! disposable keys that were not kept.

/// Correct for `rsa-sha256`, which the field does not say.
pub(crate) const NO_ALGORITHM: &str = "\
     DKIM-Signature: v=1; c=relaxed/relaxed; d=bank.example; s=s; h=from:subject; bh=UrA8rmgY\
     3eNBotmDWtzAmHyn5RyZv8Gea45sNGsP0zw=; b=gjMyJsvnoaOiKks4yRssoGOBruS/Um5o112iJiprG3sDWflA\
     ICBnzR6gwshymFG7lEr++88fm3+1ybbUW+ybrN3DfinHrV8xBUMjhxKeUD414VU+rf6Erb1pcpxwcT+uYaGenvUj\
     5fptd6CXEvN+tyKOJjInO2O9saQ9SrioE3U=\r\n";

/// Bits of the key, the field, and the key as `p=` holds it.
pub(crate) const RSA_SIZES: [(usize, &str, &str); 4] = [
    (
        512,
        "\
     DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=bank.example; s=s; h=from:subjec\
     t; bh=UrA8rmgY3eNBotmDWtzAmHyn5RyZv8Gea45sNGsP0zw=; b=HhjmPBeFPeI36AF5wXnXhEkPqbxgDJYGa+\
     iq/SX70fyBXg2o4knmjJp47j1Ko1TxY0HHX0ck3MKRMw5osYFmGA==\r\n",
        "\
     MFwwDQYJKoZIhvcNAQEBBQADSwAwSAJBAMLyWgUAvXHnz8RK3yhuQItmMtzZVwQyer9jhMaiZktgYnnEtJXhk6T5\
     LmK+bK2EjwqjftxDsPNkLWqU3jMqyX0CAwEAAQ==",
    ),
    (
        768,
        "\
     DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=bank.example; s=s; h=from:subjec\
     t; bh=UrA8rmgY3eNBotmDWtzAmHyn5RyZv8Gea45sNGsP0zw=; b=BJ1qtI6peS/mVx5MOiYAcZahsbULQ/jIem\
     0IYnzWdniRfBrO/secF3RzLKL423Lkb8r4bVXJXb2LkKTBA3+kZ5GEyXxSZlxexGFHBn/r5mHgJOtJF7MtgrbOQW\
     ShthTI\r\n",
        "\
     MHwwDQYJKoZIhvcNAQEBBQADawAwaAJhAKUoB9MdyHewsu/jP2vcjyDSMq366vRPtxnEIEFLG8QG+qZ92N26lDiv\
     pT9ECKjV134ae+UV0yDdoEWAdPl1uh5i5Jaw1bXHu346FCzBJz6Vsy7XdbC8FLDdZ2WQMr5igQIDAQAB",
    ),
    (
        1016,
        "\
     DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=bank.example; s=s; h=from:subjec\
     t; bh=UrA8rmgY3eNBotmDWtzAmHyn5RyZv8Gea45sNGsP0zw=; b=YoempjhElmiityXWenb/b4DIoqTKTC+KFV\
     /TYc616Oym0zJvJY6WQ01pb8d/2IgVmTFn23L6NWBzLueJ1KgI+O4l3UPR6vgWjGxA1ysa8FhYdhcykbIV91pgkX\
     ilnwvz/uV8CuYPZQ68rByfEObuDkNynKrKkF4VxiJHUfPMcg==\r\n",
        "\
     MIGeMA0GCSqGSIb3DQEBAQUAA4GMADCBiAKBgADYfG33Q8VfymLbTEP+whROE7r2DwE5sfz4Q9dVS7PIHU0plnBy\
     rB5KQP9wA3QIw5xl+cijHNSfFQmnxy2ASa2OhPFFsMCsGDCUmu1ECK9sRbxUSzUt5DfNLMZoadVVwMkvBSzc/E02\
     b0n4wjO4LbF9Qagbiecpt4Ek6QUCaBjfAgMBAAE=",
    ),
    (
        1024,
        "\
     DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=bank.example; s=s; h=from:subjec\
     t; bh=UrA8rmgY3eNBotmDWtzAmHyn5RyZv8Gea45sNGsP0zw=; b=oWZLggG0r+jUQZuRCCphCp/UldnSLkwZUW\
     cdyt72Z36IPITEDNYbgNJA2eOAyUe8TBAy5RlNxVg94qliAjhzYzgnuCdqXLH6LH9c1wPEGImUAUS8yqYzhQK8eL\
     Z6hmPwHvR/I7x9SIstwGuZPAswIkyuVVRzHruFThboWrTO/kY=\r\n",
        "\
     MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDDiuXFWTlKhjnywfKCf1b9RAF9VQslxlWinjC1gP7l0R9YI392\
     ajVhp+U7e9Yfo20cP6Z7C/OwyFZzO05Vhsd6jyA8H+mvLEes2xoWiHK5UM8KOZlTJNZvbCXy6iHbThi8u2O6w9kd\
     R2Nm/e94Jd/RV/asnrQNDFDNR2oalrG8cQIDAQAB",
    ),
];

/// The last key again, without the sequence that names the algorithm.
pub(crate) const RSA_1024_INNER: &str = "\
     MIGJAoGBAMOK5cVZOUqGOfLB8oJ/Vv1EAX1VCyXGVaKeMLWA/uXRH1gjf3ZqNWGn5Tt71h+jbRw/pnsL87DIVnM7\
     TlWGx3qPIDwf6a8sR6zbGhaIcrlQzwo5mVMk1m9sJfLqIdtOGLy7Y7rD2R1HY2b973gl39FX9qyetA0MUM1HahqW\
     sbxxAgMBAAE=";

/// Four signatures of `bank.example`, selectors `s1` to `s4`, on `PLAIN` from `mail.bank.example`. The library made
/// them with one disposable RSA key of 2,048 bits, which was not kept: this is its `p=`.
pub(crate) const RSA_2048: (&str, [&str; 4]) = (
    "\
     MIIBCgKCAQEA+qI3U9DGcLDtk22FZ3AIHndnbfPVlUJjxeCvc5NZNjvoFRQFYHRTqAj7ZIUNXHlxPS1OrzncxemA\
     ZOg1O/oN6quQ7DbTmePgi3k8/Yw32wQ1km3smy7l8CqQnqI/53vZht+kFJGe4VRHUmTbmBEGqcW/Yo05gD6a5GgG\
     jwMv0uUBknXQLbL29ZI7sOvW8cZta79mIHBGCwxNWm+hdEjPSigmqlspQLoQ/7hktGdcFCX0FCHpGh464X28jm91\
     Qct+5Ka9MAJcvIwDoJRZGcIQL2Rg/8lMY6jr22p8h5EfneNqklavM4pRlo/A3gj4aAMHDpAYBfWUuiZLYSAtaKgF\
     TQIDAQAB",
    [
        "\
     DKIM-Signature: v=1; a=rsa-sha256; s=s1; d=bank.example; c=relaxed/relaxed;\r\n\th=Subje\
     ct:From; t=1798554490; bh=UrA8rmgY3eNBotmDWtzAmHyn5RyZv8Gea45sNGsP0z\r\n\tw=; b=ARfuTfdo\
     dcb2ZTcq7s4n6sE166rW3W12YF/ngVi67ly/+VT1ZWmAjZ/lygvesaDQA9LJw\r\n\t4cUzk59Vbi0spoyhbyCJI\
     8/9LVnjbDkHmV+0L62wEHh1vB8cSnXIuv8WnnLr4zH8ZKnymy1rR+S\r\n\tEB6H7Muu6V2/IITGg2EoHg63Ox8H\
     Eqnv8tfhoPpY2t78lhm7MKM3T61V0j8krD6QEiB5UCkolqv\r\n\tQsnQ7RqKhKLvGhGR1/Kd9MhEsostXQHaFJT\
     3r2xIgUvjLJlI6buIGoIo8pu5V71dZITzzrYXVBD\r\n\tswg6HLMmVsluqO6Cn/5kIC+8deKzsz+3FhuBRPw2dn\
     NfFbOg==;\r\n",
        "\
     DKIM-Signature: v=1; a=rsa-sha256; s=s2; d=bank.example; c=relaxed/relaxed;\r\n\th=Subje\
     ct:From; t=1798554490; bh=UrA8rmgY3eNBotmDWtzAmHyn5RyZv8Gea45sNGsP0z\r\n\tw=; b=drcU+Azl\
     kdN22YzXsBTdI/KI2WKUNttIskMJB0j1w6rfFT5vwywqhl8hEauVK1U8jZcHE\r\n\tUW1He5g0cVgZyERg8urTy\
     UPZqy1EPTdZ1frziTuWBwjocnO+f55labV0KZMigVfDl0EmQiFg4rD\r\n\tekipFnleaI1lClS0x26CV2VnX2Rc\
     aQcJSabMKkoL9j69Plny+3B41z5sqBh8Uq8FaHgqpj3D+kU\r\n\t075TTlO8pjEKvAKp7lRO0AvWwbcaREI2+ce\
     B35/puf/Vn+DS6XYNOXXFVGdPUNCs66xVAbYcKVy\r\n\tSQfPUBL+7621xVtMPK/9Gt1Ogua4WZ+KHjZdIhw0qq\
     d58Vjg==;\r\n",
        "\
     DKIM-Signature: v=1; a=rsa-sha256; s=s3; d=bank.example; c=relaxed/relaxed;\r\n\th=Subje\
     ct:From; t=1798554490; bh=UrA8rmgY3eNBotmDWtzAmHyn5RyZv8Gea45sNGsP0z\r\n\tw=; b=50m2RJ02\
     IFIYWJOYJCIkM91jThl8ClCmrq/orYeaDEMZKn5WaaaehCD5jVEn6ZDiw4LxH\r\n\tjCFktpWeYrquehHuYjjJI\
     ZvnDd49kRHytjrcbq8j3RmE89xAKzQeFH0RVXWPgsaJXfZBD6R6A2T\r\n\t8KpWSDHY+2LoIDzTEG+HVZmNezS3\
     CcLYLTSN0qg6T4S7B+zCv3cLzp2572auJhcCj2AuMLIOHvd\r\n\t9BW3/G5tNAfueVaGh7QZFAB06jf0m7G4SUZ\
     d+UwHsrjsFE6EshNEMWkPd1XUYhZpkI1lYrtJL2s\r\n\tJXupJHSEZtCoXE0iUlTYPztlq6oEK09pOE7OJ0ooH3\
     v4milw==;\r\n",
        "\
     DKIM-Signature: v=1; a=rsa-sha256; s=s4; d=bank.example; c=relaxed/relaxed;\r\n\th=Subje\
     ct:From; t=1798554490; bh=UrA8rmgY3eNBotmDWtzAmHyn5RyZv8Gea45sNGsP0z\r\n\tw=; b=gGoMjNxt\
     L71KlYjROAldhN1rmzKDvXzZ8GGV/QBGGek4fZsssZ5GdwF7nJ1dtUdJRzsyp\r\n\ta6ycPQsBBIMRUfB+IE14g\
     FEWyHJM2MxCQksN3GSBVs6XqtXodGcYh3sCTzGhgnvdT6KBH6ZjPmQ\r\n\teLJ4rnyl1O1flt5fs6EnqDf4holv\
     GX37/hKgweit9bapkHJ/alcd/Kqy5o8onf3cbUAWjZgztN9\r\n\taQ87Gc+yDddvt4xlferRPJ2/loeBgDwJb6H\
     ztK4mMLAwyVxjnn+TgJwkCGyObww2aDCyXl/zw3v\r\n\tQdqmrkiQvHbx3BQANvHcU4O4a0lNoq0WIYFhTDoDNK\
     l8hp/g==;\r\n",
    ],
);
