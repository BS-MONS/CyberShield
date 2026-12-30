package com.cybershield.ai;

import com.cybershield.model.NetworkEvent;

public record LabeledEvent(NetworkEvent event, boolean anomalous) {
}
