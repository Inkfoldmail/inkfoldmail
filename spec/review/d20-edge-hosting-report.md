# Edge hosting: port 25, reverse DNS and a TPM (the report behind fact D20)

This is the report of one Opus 5.6 research agent, saved as it was returned on 2026-12-28. It is one
reader's account of the pages it fetched. Nothing in it was tested on a real machine, and the architect
did not fetch the pages again. `spec/facts.md` row D20 summarises it; ADR-015 depends on it.

---

**Edge hosting: port 25 + reverse DNS + TPM. Date checked: 2026-12-28.** Research only, no files written.

**Bottom line**
- No offer meets all of 1 to 3 without a request or caveat. No free offer is confirmed.
- **AWS EC2 is the best documented:** measured boot, PCR sealing and "TPM state not in snapshots" are all stated. Its port 25 needs an approval that can be refused.
- **Exoscale is the closest smaller host:** it has a vTPM, but PCR/measured boot and snapshot behaviour are undocumented.
- **OVHcloud dedicated is the only one found with port 25 open by default**, but its TPM evidence is a forum post.

**Labels:** [O] = *observed*, on a page I fetched (via a tool that extracts or summarises pages). [S] = seen only in a search-result summary; treat as unconfirmed. [J] = *judgment*.

**Inbound port 25:** the provider pages cover outbound only. I assume inbound works once your own firewall allows it [J].

**Prices:** monthly figures are my arithmetic (hourly × 730), before tax.

## 1. Table

| Provider / product | Port 25 outbound | Reverse DNS | TPM | Smallest plan, price | Status | Sources |
|---|---|---|---|---|---|---|
| AWS EC2, NitroTPM | Blocked; removal on request [O]. Form asks for use case and anti-spam plan, up to 48 h, can be denied [S] | Elastic IP, self-service [O]; IPv6 Unknown | vTPM; measured boot and PCR sealing documented [O]. No preconfigured Linux AMI: build your own [O] | t3.micro (1 GB) $0.0104/h ≈ $7.59, before IPv4 and disk. Target size: t3.medium $30.51 + IPv4 $3.65 + 80 GB gp3 $6.40 ≈ **$40.56** (compute price is N. Virginia) | Confirmed, with request | 1-7 |
| Exoscale Compute | "Outbound SMTP" restricted; request in Portal [O] | Instance and Elastic IP, via API [O]; IPv6 Elastic IP [S] | vTPM on Linux and Windows [O]; measured boot/PCRs not documented | Tiny (1 GB) + 10 GiB ≈ €11.67. Target size: Medium €34.06 + 80 GiB €8.18 ≈ **€42.24** | Partly | 8-13 |
| OVHcloud dedicated | **Not blocked by default**; anti-spam may block later [O] | IPv4 and IPv6 [O] | Physical, forum only: "SYS-1 and RISE-S-1 have TPM 2.0"; non-budget servers "should have" it [O, forum] | RISE-S €64.99; Advance-1 (2024) €114.99 [O]. Setup fee in EUR Unknown | Partly | 14-18 |
| OVHcloud VPS | Not blocked, except Local Zones [O]. The US FAQ says blocked [S] | Yes [O] | Unknown | - | Unknown | 14, 15, 19 |
| OVHcloud Public Cloud | Blocked; support can unblock, never in Local Zones [O] | Guide exists [O] | Unknown | - | Unknown | 14, 20 |
| Scaleway Elastic Metal | Closed; per-zone console switch [S] | Unknown | Physical/firmware TPM on EM-IX20E, EM-BX30E, EM-LX30E [S] | Unknown | Partly (site refused fetches) | 21, 22 |
| Scaleway Instances, Dedibox | Instances: open via security group [S]; Dedibox Unknown | Unknown | Unknown | - | Unknown | - |
| Hetzner Cloud | Blocked; request after 1 month + first paid invoice [O] | Unknown | **None**: "do not support vTPM" [O] | - | Not offered | 23 |
| Hetzner dedicated | Blocked; self-unblock after 1 month + first invoice [O] | Yes [S] | Firmware TPM on consumer-grade boards, enabled via KVM, per a third-party guide [O]; no Hetzner statement found | AX42 €99 + €49 setup; its TPM is Unknown | Partly | 24-26 |
| Google Compute Engine | Blocked; "some projects" exempt, no request route on the page [O] | IPv4 and IPv6 [O] | vTPM, measured boot, sealing [O] | - | Does not qualify | 27-30 |
| Azure Trusted Launch | Open only on Enterprise/MCA-E; blocked on all other types [O]. Enterprise Dev/Test can request | IPv4 only [O] | vTPM, measured boot, no extra cost [O] | Unknown | Does not qualify for a small operator | 31-34 |
| Oracle, paid shielded VM | Blocked; exemption by service-limit request [O] | By support request, IPv4/IPv6 [O] | TPM + measured boot on E3-E6.Flex, Standard3.Flex, Optimized3.Flex [O] | Unknown (price page refused) | Confirmed, with request | 35-38 |
| Vultr | Blocked; ticket, approval not guaranteed [O] | Unknown | Unknown | - | Unknown | 39 |
| Akamai/Linode | Blocked for new accounts; ticket [O] | Yes [J] | Unknown | - | Unknown | 40 |
| DigitalOcean | Blocked on all Droplets [O] | Unknown | Unknown | - | Does not qualify | 41 |
| netcup | Blocked; remove the rule yourself [O] | Unknown | **None**: "currently not supported" [O] | - | Not offered | 42, 43 |
| IONOS | Blocked; phone support once FQDN, PTR and SPF exist [O] | Yes [O] | Unknown: one passing "TPM 2.0" mention, no setup page | - | Unknown | 44, 45 |
| UpCloud | Closed on new accounts; request [O] | Unknown | Unknown | - | Unknown | 46 |
| Contabo | Unknown | Unknown | Unknown | - | Unknown | - |
| Gcore | Blocked; request with business reason [O] | IPv4/IPv6 [S] | vTPM per one forum post only [O] | - | Partly | 25, 47 |
| IBM Cloud bare metal (VPC) | Unknown | Unknown | Physical TPM 2.0 on all, off by default [O] | Unknown | Unknown | 48 |

**Confidential VMs:** IONOS offers AMD SEV-SNP with its own attestation tool; I found no vTPM mention [S]. I found no confidential-VM offer with both a documented vTPM and usable port 25.

## 2. Answers

**A. Who holds vTPM state, and do snapshots carry it?**
The provider holds it in every vTPM offer, so sealing does not protect against the provider or, in some cases, someone controlling your account [J].
- **AWS:** state is not in EBS snapshots or VM exports. Key material survives stop/start. A new instance type must also support NitroTPM. AWS contradicts itself on root-volume replacement: one page says keys persist, another (in its AMI section) says they are reset. [O: 2, 6, 7]
- **Google:** vTPM secrets are "not accessible" on instances restored from a snapshot [O: 29].
- **Azure is the risk case.** Encrypted vTPM state is "stored with the VM's OS disk". Backup/restore keeps the storage hierarchy, so sealed keys can survive a restore. The same page says a manual snapshot plus new VM regenerates the vTPM identity and may lose keys. The FAQ describes snapshots with "locked vTPM state", implying they carry state. [O: 32, 33]
- **Oracle:** TPM data is not kept on migration; no live or reboot migration; shape is fixed after launch [O: 35].
- **Exoscale:** snapshot, resize and migration behaviour is undocumented. Ask, or test, before relying on it.

**B. Surviving kernel and bootloader updates**
- Bind to a signing key, not to fixed values. systemd suggests some combination of **PCR 7** (Secure Boot state and certificates), **PCR 11** (the unified kernel image) and **PCR 14** (shim/MOK, if used). It advises against 0 and 2, which change with firmware. [O: 49]
- `systemd-measure`, normally run through `ukify`, signs the expected PCR 11 values at build time. `systemd-cryptenroll --tpm2-public-key=` accepts any validly signed image; its signed-PCR default is 11. [O: 49, 50]
- `systemd-pcrlock` predicts PCR values and keeps the policy in TPM storage, but its manual calls it experimental [O: 51].
- `--tpm2-pcrs` now defaults to *no* PCRs, so set it explicitly. Enrol a recovery key. [O: 49]
- Red Hat also advises keeping a strong passphrase, because PCR values can change [S: 52].

**C. Free tier**
None confirmed.
- **Oracle Always Free:** its shapes (E2.1.Micro, A1.Flex) are not on the fetched shielded-VM list, and port 25 is blocked by default [O: 35, 36].
- **AWS:** up to $200 credit, and the account closes after 6 months or when credits run out, so it is a trial only. Whether a free-plan account can get port 25 removed is Unknown. [O: 53]
- **Google and Azure** fail on port 25.

**D. Hardware replaced, or VM rebuilt**
- AWS says NitroTPM-bound BitLocker volumes work only on the original instance [O: 2].
- Oracle says a migrated VM has new PCR values [O: 35].
- Exoscale tells users to keep a recovery key outside the instance in case the vTPM is lost [O: 9].
- Scaleway warns that a BIOS update can clear the TPM and advises exporting keys [S: 21].
- IBM clears the TPM when a server is deleted [O: 48].
- I found no OVHcloud or Hetzner statement on TPM after a motherboard swap. Plan for loss: an offline recovery key, or re-enrolment of the edge [J].

## 3. Shortlist
- **Qualifies fully:** none confirmed.
- **Qualifies with a request or caveat:** AWS EC2 (port 25 approval); Oracle paid shielded VM (port 25 exemption, PTR by ticket, price unknown); Exoscale (SMTP request; confirm PCRs and snapshots); OVHcloud dedicated (confirm TPM per model); Scaleway Elastic Metal (confirm everything); Hetzner dedicated (confirm TPM per model, 1-month wait).
- **Does not qualify:** Hetzner Cloud, netcup, Google, Azure without an enterprise agreement, DigitalOcean.
- **TPM unknown:** OVHcloud VPS and Public Cloud, Vultr, Linode, IONOS, UpCloud, Contabo, Gcore, Scaleway Instances/Dedibox.

## 4. Not verified
- Refused automated fetches (403): Scaleway docs and pricing, Oracle pricing, the AWS port 25 request article, Red Hat's guide.
- Azure prices and OVHcloud's full price list did not render.
- "Unknown" on TPM means I found no documentation, not that it is absent.
- Google: vTPM state during live migration is not documented on the pages I read.
- Nothing was tested on a real machine.

**Suggested next step [J]:** ask OVHcloud (TPM 2.0 on RISE-S, and after a board swap) and Exoscale (PCR measurements; is vTPM state in snapshots?) before fixing the design.

## Sources
1 docs.aws.amazon.com/AWSEC2/latest/UserGuide/nitrotpm.html
2 …/UserGuide/enable-nitrotpm-prerequisites.html
3 …/UserGuide/ec2-resource-limits.html; request form [S]: repost.aws/knowledge-center/ec2-port-25-throttle
4 …/UserGuide/Using_Elastic_Addressing_Reverse_DNS.html
5 aws.amazon.com/ec2/instance-types/t3/ ; aws.amazon.com/vpc/pricing/ ; aws.amazon.com/ebs/pricing/
6 …/UserGuide/working-with-isolated-amis.html
7 …/UserGuide/replace-root.html
8 changelog.exoscale.com/tpm-20-support-for-virtual-machines/
9 community.exoscale.com/product/compute/instances/how-to/bitlocker-windows/
10 community.exoscale.com/product/networking/security-group/overview/
11 community.exoscale.com/reference/api/compute/reverse-dns/
12 www.exoscale.com/pricing/
13 community.exoscale.com/reference/terraform/provider/resources/compute_instance/ ; IPv6 [S]: …/resources/elastic_ip/
14 docs.ovhcloud.com/en/guides/bare-metal-cloud/dedicated-servers/mail-sending-optimization
15 docs.ovhcloud.com/en/guides/bare-metal-cloud/virtual-private-servers/configuring-reverse-dns.md
16 community.ovhcloud.com/t/which-servers-have-tpm-v2/1278
17 blog.ovhcloud.com/en/posts/pricing-evolution-of-public-cloud-bare-metal-and-vps-at-ovhcloud/
18 blog.ovhcloud.com/en/posts/dedicated-servers-pricing-update-h2-2026/ (says Rise is not affected)
19 docs.ovhcloud.com/en/guides/bare-metal-cloud/virtual-private-servers/vps-faq ; US [S]: docs.us.ovhcloud.com/en/bare-metal-cloud/vps/faq
20 docs.ovhcloud.com/en/guides/public-cloud/cross-functional/faq-pci
21 [S] www.scaleway.com/en/docs/elastic-metal/reference-content/elastic-metal-security-features/
22 [S] www.scaleway.com/en/docs/elastic-metal/how-to/enable-smtp ; Instances [S]: www.scaleway.com/en/docs/instances/how-to/send-emails-from-your-instance/
23 docs.hetzner.com/cloud/servers/faq
24 docs.hetzner.com/robot/dedicated-server/faq/faq/ ; reverse DNS [S]: robot.hetzner.com/doc/webservice/en.html
25 linuxcontainers.org/incus-os/docs/main/getting-started/installation/cloud-hetzner/ ; forum: discuss.linuxcontainers.org/t/cloud-provider-hosting-compatible-for-incusos/26445
26 www.hetzner.com/dedicated-rootserver/ax42/
27 docs.cloud.google.com/compute/docs/tutorials/sending-mail
28 docs.cloud.google.com/compute/shielded-vm/docs/shielded-vm
29 docs.cloud.google.com/compute/docs/disks/restore-snapshot
30 docs.cloud.google.com/compute/docs/instances/create-ptr-record
31 learn.microsoft.com/en-us/azure/virtual-network/troubleshoot-outbound-smtp-connectivity
32 learn.microsoft.com/en-us/azure/virtual-machines/trusted-launch-faq
33 learn.microsoft.com/en-us/azure/azure-sovereign-clouds/public/bcdr-impacts-sovereign-controls
34 learn.microsoft.com/en-us/azure/dns/dns-reverse-dns-for-azure-services
35 docs.oracle.com/en-us/iaas/Content/Compute/References/shielded-instances.htm
36 docs.oracle.com/en-us/iaas/Content/FreeTier/freetier_topic-Always_Free_Resources.htm
37 docs.oracle.com/en-us/iaas/releasenotes/changes/f7e95770-9844-43db-916c-6ccbaf2cfe24
38 docs.oracle.com/en-us/iaas/Content/Network/Concepts/reverse_dns.htm
39 docs.vultr.com/support/products/compute/why-is-smtp-blocked
40 www.akamai.com/cloud/community/questions/19082/i-just-created-my-first-linode-and-i-cant-send-emails-why
41 docs.digitalocean.com/products/droplets/details/limits/
42 www.netcup.com/en/blog/webhosting/new-netcup-firewall
43 netcup.com/en/helpcenter/documentation/server/windows-installation
44 www.ionos.com/help/server-cloud-infrastructure/firewall-policies/unblocking-port-25-for-sending-emails/
45 docs.ionos.com/cloud/backup-and-storage/images-snapshots/public-images/deactivate-vbs-hvci-microsoft-windows-server-2025 ; confidential VM [S]: docs.ionos.com/cloud/compute-services/compute-engine/confidential-computing-vm
46 upcloud.com/docs/guides/sending-email-smtp-best-practices/
47 docs.gcore.com/cloud/use-cases/set-up-a-mailing-server-in-gcore-cloud-vm
48 www.ibm.com/new/announcements/securing-the-boot-process-for-ibm-cloud-bare-metal-servers-for-vpc
49 www.freedesktop.org/software/systemd/man/latest/systemd-cryptenroll.html
50 …/man/latest/systemd-measure.html
51 …/man/latest/systemd-pcrlock.html
52 [S] docs.redhat.com, RHEL 9 Security hardening, policy-based decryption chapter
53 aws.amazon.com/free/
