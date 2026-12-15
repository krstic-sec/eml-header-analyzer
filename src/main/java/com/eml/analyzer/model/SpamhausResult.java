package com.eml.analyzer.model;

import com.eml.analyzer.integration.LookupStatus;
import java.util.List;

public record SpamhausResult(
        String ip,
        boolean checked,
        boolean listed,
        LookupStatus lookupStatus,
        List<String> returnCodes,
        String description
) {}
