package com.eml.analyzer.model;

import java.util.List;

public record LiveDnsReport(
        boolean airGapped,
        String targetDomain,
        DnsSpfRecord spf,
        DnsDmarcRecord dmarc,
        List<DnsDkimKeyRecord> dkimKeys,
        List<String> mxRecords,
        boolean mxFound,
        boolean bimiFound,
        String bimiRecord,
        String bimiQueryHost
) {}
