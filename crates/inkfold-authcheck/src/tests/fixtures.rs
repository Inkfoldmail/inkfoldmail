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
