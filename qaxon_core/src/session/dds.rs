use super::Session;
use crate::types::{
    service_request_topic, service_response_topic, AclDirection, DdsEndpointMetadata, ServiceId,
    TopicHash,
};
use std::collections::HashMap;
use std::sync::atomic::Ordering;

impl Session {
    /// Return the effective DDS partition QoS list for this session.
    ///
    /// Runtime overrides are scoped to this session and never mutate
    /// process-global state; without an override the environment-derived
    /// `QAXON_DDS_PARTITION` default is returned.
    pub fn dds_partition_qos(&self) -> Result<Vec<String>, String> {
        if let Some(partitions) = self.dds_partition_override.read().unwrap().clone() {
            return Ok(partitions);
        }
        crate::security_config::dds_partitions_checked()
    }

    /// Return the effective static endpoint DDS data-tag map for this session.
    pub fn dds_data_tags_qos(&self) -> Result<HashMap<String, String>, String> {
        if let Some(tags) = self.dds_data_tags_override.read().unwrap().clone() {
            return Ok(tags);
        }
        crate::security_config::dds_data_tags_checked()
    }

    /// Effective default DDS metadata assigned to newly created endpoints.
    pub(crate) fn default_dds_metadata(&self) -> Result<DdsEndpointMetadata, String> {
        Ok(DdsEndpointMetadata {
            partitions: self.dds_partition_qos()?,
            data_tags: self.dds_data_tags_qos()?,
        })
    }

    pub(crate) fn validate_dds_metadata_shape(
        metadata: &DdsEndpointMetadata,
    ) -> Result<(), String> {
        let mut entry = crate::daemon::discovery_shm::TopicEntry::default();
        entry.set_dds_partitions(&metadata.partitions)?;
        entry.set_dds_data_tags(&metadata.data_tags)?;
        Ok(())
    }

    fn normalize_dds_metadata(
        mut metadata: DdsEndpointMetadata,
    ) -> Result<DdsEndpointMetadata, String> {
        metadata.partitions =
            crate::security_config::canonicalize_dds_partitions(&metadata.partitions)?;
        let original_len = metadata.data_tags.len();
        let mut normalized = HashMap::with_capacity(original_len);
        for (name, value) in metadata.data_tags.drain() {
            let name = name.trim().to_string();
            let value = value.trim().to_string();
            if normalized.insert(name, value).is_some() {
                return Err("duplicate DDS data tag name after trimming".into());
            }
        }
        if normalized.len() != original_len {
            return Err("duplicate DDS data tag name after trimming".into());
        }
        crate::security_config::validate_dds_data_tags(&normalized)?;
        metadata.data_tags = normalized;
        Self::validate_dds_metadata_shape(&metadata)?;
        Ok(metadata)
    }

    pub(crate) fn dds_topic_label(&self, topic_hash: TopicHash, fallback: &str) -> String {
        let names = self.topic_name_cache.read().unwrap();
        let label = names
            .get(&topic_hash)
            .map(String::as_str)
            .unwrap_or(fallback);
        crate::security_config::dds_topic_for_label(label)
    }

    fn validate_endpoint_permission(
        &self,
        direction: AclDirection,
        topic_hash: TopicHash,
        fallback_label: &str,
        metadata: &DdsEndpointMetadata,
    ) -> Result<(), String> {
        let Some(policy) = self.security_policy() else {
            return Ok(());
        };
        let dds_topic = self.dds_topic_label(topic_hash, fallback_label);
        if policy.allows_dds_with_context(
            &dds_topic,
            direction,
            &metadata.partitions,
            &metadata.data_tags,
        ) {
            Ok(())
        } else {
            Err(format!(
                "DDS partition/data-tag QoS update would violate {} permission for {dds_topic}",
                match direction {
                    AclDirection::Publish => "publish",
                    AclDirection::Subscribe => "subscribe",
                }
            ))
        }
    }

    fn validate_all_local_dds_permissions(
        &self,
        metadata: &DdsEndpointMetadata,
    ) -> Result<(), String> {
        if self.security_policy().is_none() {
            return Ok(());
        }
        let snapshots = self.local_endpoint_dds_snapshots();
        for (direction, topic_hash, label, _gid, _old) in snapshots {
            self.validate_endpoint_permission(direction, topic_hash, &label, metadata)?;
        }
        Ok(())
    }

    #[allow(clippy::type_complexity)]
    fn local_endpoint_dds_snapshots(
        &self,
    ) -> Vec<(
        AclDirection,
        TopicHash,
        String,
        [u8; 16],
        DdsEndpointMetadata,
    )> {
        let mut snapshots = Vec::new();
        {
            let pubs = self.graph_cache.local_publishers.read().unwrap();
            for entity in pubs.values().flatten() {
                snapshots.push((
                    AclDirection::Publish,
                    entity.topic_hash,
                    entity.topic_name.clone(),
                    entity.gid,
                    entity.dds.clone(),
                ));
            }
        }
        {
            let subs = self.graph_cache.local_subscriptions.read().unwrap();
            for entity in subs.values().flatten() {
                snapshots.push((
                    AclDirection::Subscribe,
                    entity.topic_hash,
                    entity.topic_name.clone(),
                    entity.gid,
                    entity.dds.clone(),
                ));
            }
        }
        snapshots
    }

    fn apply_session_dds_override(
        &self,
        metadata: &DdsEndpointMetadata,
        update_partitions: bool,
        update_tags: bool,
    ) -> Result<(), String> {
        let previous_partitions = self.dds_partition_override.read().unwrap().clone();
        let previous_tags = self.dds_data_tags_override.read().unwrap().clone();
        let snapshots = self.local_endpoint_dds_snapshots();
        // Mutate graph-cache endpoint metadata while holding both maps so a
        // concurrent reader never sees a mixed partition/tag generation.
        {
            let mut pubs = self.graph_cache.local_publishers.write().unwrap();
            for entity in pubs.values_mut().flatten() {
                if update_partitions {
                    entity.dds.partitions = metadata.partitions.clone();
                }
                if update_tags {
                    entity.dds.data_tags = metadata.data_tags.clone();
                }
            }
        }
        {
            let mut subs = self.graph_cache.local_subscriptions.write().unwrap();
            for entity in subs.values_mut().flatten() {
                if update_partitions {
                    entity.dds.partitions = metadata.partitions.clone();
                }
                if update_tags {
                    entity.dds.data_tags = metadata.data_tags.clone();
                }
            }
        }
        if update_partitions {
            *self.dds_partition_override.write().unwrap() = Some(metadata.partitions.clone());
        }
        if update_tags {
            *self.dds_data_tags_override.write().unwrap() = Some(metadata.data_tags.clone());
        }
        if let Err(error) = self.sync_local_dds_metadata_to_daemon() {
            // Restore graph/session metadata on failure.
            {
                let mut pubs = self.graph_cache.local_publishers.write().unwrap();
                for entity in pubs.values_mut().flatten() {
                    if let Some((_, _, _, _, old)) =
                        snapshots.iter().find(|(direction, _, _, gid, _)| {
                            *direction == AclDirection::Publish && gid == &entity.gid
                        })
                    {
                        entity.dds = old.clone();
                    }
                }
            }
            {
                let mut subs = self.graph_cache.local_subscriptions.write().unwrap();
                for entity in subs.values_mut().flatten() {
                    if let Some((_, _, _, _, old)) =
                        snapshots.iter().find(|(direction, _, _, gid, _)| {
                            *direction == AclDirection::Subscribe && gid == &entity.gid
                        })
                    {
                        entity.dds = old.clone();
                    }
                }
            }
            *self.dds_partition_override.write().unwrap() = previous_partitions;
            *self.dds_data_tags_override.write().unwrap() = previous_tags;
            return Err(error);
        }
        self.daemon_last_response_gen.store(0, Ordering::Release);
        self.signal_graph_eventfds();
        Ok(())
    }

    /// Push each local endpoint's graph-cache DDS metadata into its discovery
    /// SHM topic entry and wake the daemon so remote matches recompute
    /// immediately.
    fn sync_local_dds_metadata_to_daemon(&self) -> Result<(), String> {
        let Some(shm) = self.daemon_shm.as_ref() else {
            return Ok(());
        };
        let mut publishers: HashMap<(TopicHash, [u8; 16]), DdsEndpointMetadata> = HashMap::new();
        {
            let pubs = self.graph_cache.local_publishers.read().unwrap();
            for entity in pubs.values().flatten() {
                publishers.insert((entity.topic_hash, entity.gid), entity.dds.clone());
            }
        }
        let mut subscriptions: HashMap<(TopicHash, [u8; 16]), DdsEndpointMetadata> = HashMap::new();
        {
            let subs = self.graph_cache.local_subscriptions.read().unwrap();
            for entity in subs.values().flatten() {
                subscriptions.insert((entity.topic_hash, entity.gid), entity.dds.clone());
            }
        }
        let _registration_guard = super::routing::lock_daemon_registration();
        let slots = crate::daemon::discovery_shm::node_owned_slot_indices(
            shm.node_table(),
            self.daemon_slot,
        );
        let mut changed = false;
        {
            let table = shm.node_table_mut();
            for slot in slots {
                let entry = &mut table[slot];
                let pub_count = (entry.pub_count as usize).min(entry.published_topics.len());
                for te in &mut entry.published_topics[..pub_count] {
                    if let Some(metadata) = publishers.get(&(te.hash, te.gid)) {
                        let old_parts = te.dds_partition_list();
                        let old_tags = te.dds_tag_map();
                        if old_parts != metadata.partitions || old_tags != metadata.data_tags {
                            te.set_dds_partitions(&metadata.partitions)?;
                            te.set_dds_data_tags(&metadata.data_tags)?;
                            changed = true;
                        }
                    }
                }
                let sub_count = (entry.sub_count as usize).min(entry.subscribed_topics.len());
                for te in &mut entry.subscribed_topics[..sub_count] {
                    if let Some(metadata) = subscriptions.get(&(te.hash, te.gid)) {
                        let old_parts = te.dds_partition_list();
                        let old_tags = te.dds_tag_map();
                        if old_parts != metadata.partitions || old_tags != metadata.data_tags {
                            te.set_dds_partitions(&metadata.partitions)?;
                            te.set_dds_data_tags(&metadata.data_tags)?;
                            changed = true;
                        }
                    }
                }
            }
        }
        if changed {
            shm.header().generation.fetch_add(1, Ordering::Release);
            crate::daemon::discovery_shm::futex_wake(&shm.header().generation);
        }
        Ok(())
    }

    /// Dynamically change the default DDS partition QoS for this session and
    /// all of its existing endpoints.
    ///
    /// Requires `QAXON_DDS_DYNAMIC_PARTITIONS=1` so existing endpoints keep
    /// their data-plane topic namespace and re-match via partition metadata.
    /// Permission policies are revalidated before the change is committed.
    pub fn set_dds_partition_qos(&self, partitions: &[String]) -> Result<(), String> {
        if !crate::security_config::dds_dynamic_partitions_enabled() {
            return Err("dynamic DDS partition QoS requires QAXON_DDS_DYNAMIC_PARTITIONS=1".into());
        }
        let tags = self.dds_data_tags_qos()?;
        let metadata = Self::normalize_dds_metadata(DdsEndpointMetadata {
            partitions: partitions.to_vec(),
            data_tags: tags,
        })?;
        self.validate_all_local_dds_permissions(&metadata)?;
        self.apply_session_dds_override(&metadata, true, false)
    }

    /// Dynamically update the default static endpoint DDS data-tag map for
    /// this session and all of its existing endpoints.
    pub fn set_dds_data_tags_qos(&self, tags: HashMap<String, String>) -> Result<(), String> {
        if !crate::security_config::dds_dynamic_partitions_enabled() {
            return Err("dynamic DDS data-tag QoS requires QAXON_DDS_DYNAMIC_PARTITIONS=1".into());
        }
        let partitions = self.dds_partition_qos()?;
        let metadata = Self::normalize_dds_metadata(DdsEndpointMetadata {
            partitions,
            data_tags: tags,
        })?;
        self.validate_all_local_dds_permissions(&metadata)?;
        self.apply_session_dds_override(&metadata, false, true)
    }

    fn update_endpoint_dds<F>(
        &self,
        direction: AclDirection,
        topic_hash: TopicHash,
        gid: [u8; 16],
        mutate: F,
    ) -> Result<(), String>
    where
        F: FnOnce(&mut DdsEndpointMetadata),
    {
        if !crate::security_config::dds_dynamic_partitions_enabled() {
            return Err(
                "dynamic DDS endpoint partition/data-tag QoS requires QAXON_DDS_DYNAMIC_PARTITIONS=1"
                    .into(),
            );
        }
        let (label, old) = match direction {
            AclDirection::Publish => {
                let map = self.graph_cache.local_publishers.read().unwrap();
                let entity = map
                    .get(&topic_hash)
                    .and_then(|entries| entries.iter().find(|entity| entity.gid == gid))
                    .ok_or("publisher endpoint not found for DDS QoS update")?;
                (entity.topic_name.clone(), entity.dds.clone())
            }
            AclDirection::Subscribe => {
                let map = self.graph_cache.local_subscriptions.read().unwrap();
                let entity = map
                    .get(&topic_hash)
                    .and_then(|entries| entries.iter().find(|entity| entity.gid == gid))
                    .ok_or("subscription endpoint not found for DDS QoS update")?;
                (entity.topic_name.clone(), entity.dds.clone())
            }
        };
        let mut metadata = old.clone();
        mutate(&mut metadata);
        let metadata = Self::normalize_dds_metadata(metadata)?;
        self.validate_endpoint_permission(direction, topic_hash, &label, &metadata)?;
        let previous = match direction {
            AclDirection::Publish => self
                .graph_cache
                .update_publisher_dds(topic_hash, gid, metadata),
            AclDirection::Subscribe => self
                .graph_cache
                .update_subscription_dds(topic_hash, gid, metadata),
        }
        .ok_or("endpoint disappeared during DDS QoS update")?;
        if let Err(error) = self.sync_local_dds_metadata_to_daemon() {
            match direction {
                AclDirection::Publish => {
                    self.graph_cache
                        .update_publisher_dds(topic_hash, gid, previous);
                }
                AclDirection::Subscribe => {
                    self.graph_cache
                        .update_subscription_dds(topic_hash, gid, previous);
                }
            }
            return Err(error);
        }
        self.daemon_last_response_gen.store(0, Ordering::Release);
        self.signal_graph_eventfds();
        Ok(())
    }

    /// Update one publisher endpoint's DDS partition list without changing
    /// sibling endpoints or the session default.
    pub fn set_publisher_dds_partition_qos(
        &self,
        topic_hash: TopicHash,
        publisher_gid: [u8; 16],
        partitions: &[String],
    ) -> Result<(), String> {
        let partitions = partitions.to_vec();
        self.update_endpoint_dds(
            AclDirection::Publish,
            topic_hash,
            publisher_gid,
            move |metadata| metadata.partitions = partitions,
        )
    }

    /// Update one publisher endpoint's static DDS data-tag map.
    pub fn set_publisher_dds_data_tags_qos(
        &self,
        topic_hash: TopicHash,
        publisher_gid: [u8; 16],
        tags: HashMap<String, String>,
    ) -> Result<(), String> {
        self.update_endpoint_dds(
            AclDirection::Publish,
            topic_hash,
            publisher_gid,
            move |metadata| metadata.data_tags = tags,
        )
    }

    /// Update one subscription endpoint's DDS partition list.
    pub fn set_subscription_dds_partition_qos(
        &self,
        topic_hash: TopicHash,
        subscription_gid: [u8; 16],
        partitions: &[String],
    ) -> Result<(), String> {
        let partitions = partitions.to_vec();
        self.update_endpoint_dds(
            AclDirection::Subscribe,
            topic_hash,
            subscription_gid,
            move |metadata| metadata.partitions = partitions,
        )
    }

    /// Update one subscription endpoint's static DDS data-tag map.
    pub fn set_subscription_dds_data_tags_qos(
        &self,
        topic_hash: TopicHash,
        subscription_gid: [u8; 16],
        tags: HashMap<String, String>,
    ) -> Result<(), String> {
        self.update_endpoint_dds(
            AclDirection::Subscribe,
            topic_hash,
            subscription_gid,
            move |metadata| metadata.data_tags = tags,
        )
    }

    pub fn publisher_dds_metadata(
        &self,
        topic_hash: TopicHash,
        publisher_gid: [u8; 16],
    ) -> Result<DdsEndpointMetadata, String> {
        self.graph_cache
            .publisher_dds(topic_hash, publisher_gid)
            .ok_or_else(|| "publisher endpoint not found".into())
    }

    pub fn subscription_dds_metadata(
        &self,
        topic_hash: TopicHash,
        subscription_gid: [u8; 16],
    ) -> Result<DdsEndpointMetadata, String> {
        self.graph_cache
            .subscription_dds(topic_hash, subscription_gid)
            .ok_or_else(|| "subscription endpoint not found".into())
    }

    /// Effective metadata for a subscription reader token (or the first
    /// subscription endpoint for a topic when no reader token is supplied).
    pub(crate) fn subscription_metadata_for_reader(
        &self,
        topic_hash: TopicHash,
        reader_token: u64,
    ) -> Result<DdsEndpointMetadata, String> {
        let gid = self
            .subscription_reader_gids
            .lock()
            .unwrap()
            .get(&(topic_hash, reader_token))
            .copied();
        if let Some(gid) = gid {
            if let Some(metadata) = self.graph_cache.subscription_dds(topic_hash, gid) {
                return Ok(metadata);
            }
        }
        {
            let subs = self.graph_cache.local_subscriptions.read().unwrap();
            if let Some(entity) = subs
                .get(&topic_hash)
                .and_then(|entries| entries.last())
                .or_else(|| {
                    subs.values()
                        .flatten()
                        .find(|entity| entity.topic_hash == topic_hash)
                })
            {
                return Ok(entity.dds.clone());
            }
        }
        self.default_dds_metadata()
    }

    /// Effective metadata for a publisher endpoint GID, falling back to the
    /// session default when the GID is not registered locally (legacy paths).
    pub(crate) fn publisher_metadata_for_gid(
        &self,
        topic_hash: TopicHash,
        publisher_gid: [u8; 16],
    ) -> Result<DdsEndpointMetadata, String> {
        if let Some(metadata) = self.graph_cache.publisher_dds(topic_hash, publisher_gid) {
            return Ok(metadata);
        }
        {
            let pubs = self.graph_cache.local_publishers.read().unwrap();
            if let Some(entity) = pubs
                .get(&topic_hash)
                .and_then(|entries| {
                    entries
                        .iter()
                        .find(|entity| entity.gid == publisher_gid)
                        .or_else(|| entries.first())
                })
                .or_else(|| {
                    pubs.values()
                        .flatten()
                        .find(|entity| entity.topic_hash == topic_hash)
                })
            {
                return Ok(entity.dds.clone());
            }
        }
        if let Some(shm) = self.daemon_shm.as_ref() {
            let table = shm.node_table();
            let _gen = shm.header().generation.load(Ordering::Acquire);
            for idx in 0..table.len() {
                if table[idx].is_overflow() {
                    continue;
                }
                for te in crate::daemon::discovery_shm::node_published_topics(table, idx) {
                    if te.hash == topic_hash && te.gid == publisher_gid {
                        return Ok(DdsEndpointMetadata {
                            partitions: te.dds_partition_list(),
                            data_tags: te.dds_tag_map(),
                        });
                    }
                }
            }
        }
        self.default_dds_metadata()
    }

    /// Publisher partition list for a sample source GID, including endpoints
    /// registered by another local session in the discovery SHM.
    pub(crate) fn publisher_partitions_for_gid(
        &self,
        topic_hash: TopicHash,
        publisher_gid: [u8; 16],
    ) -> Option<Vec<String>> {
        if let Some(metadata) = self.graph_cache.publisher_dds(topic_hash, publisher_gid) {
            return Some(metadata.partitions);
        }
        let shm = self.daemon_shm.as_ref()?;
        let table = shm.node_table();
        let _gen = shm.header().generation.load(Ordering::Acquire);
        for idx in 0..table.len() {
            if table[idx].is_overflow() {
                continue;
            }
            for te in crate::daemon::discovery_shm::node_published_topics(table, idx) {
                if te.hash == topic_hash && te.gid == publisher_gid {
                    return Some(te.dds_partition_list());
                }
            }
        }
        None
    }

    /// Restore environment-derived DDS partition/data-tag metadata for this
    /// session (clears the session runtime QoS overrides).
    pub fn clear_dds_qos_overrides(&self) -> Result<(), String> {
        let metadata = Self::normalize_dds_metadata(DdsEndpointMetadata {
            partitions: crate::security_config::dds_partitions_checked()?,
            data_tags: crate::security_config::dds_data_tags_checked()?,
        })?;
        self.validate_all_local_dds_permissions(&metadata)?;
        let previous_partitions = self.dds_partition_override.read().unwrap().clone();
        let previous_tags = self.dds_data_tags_override.read().unwrap().clone();
        {
            let mut pubs = self.graph_cache.local_publishers.write().unwrap();
            for entity in pubs.values_mut().flatten() {
                entity.dds = metadata.clone();
            }
        }
        {
            let mut subs = self.graph_cache.local_subscriptions.write().unwrap();
            for entity in subs.values_mut().flatten() {
                entity.dds = metadata.clone();
            }
        }
        *self.dds_partition_override.write().unwrap() = None;
        *self.dds_data_tags_override.write().unwrap() = None;
        if let Err(error) = self.sync_local_dds_metadata_to_daemon() {
            *self.dds_partition_override.write().unwrap() = previous_partitions;
            *self.dds_data_tags_override.write().unwrap() = previous_tags;
            return Err(error);
        }
        self.daemon_last_response_gen.store(0, Ordering::Release);
        self.signal_graph_eventfds();
        Ok(())
    }

    /// Remove a topic's shared-memory ring after its local endpoints were
    /// destroyed so a restarted/recreated endpoint derives a fresh ring from
    /// the rotated SHM key or updated `QAXON_DDS_TOPIC_CRYPTO` policy.
    ///
    /// Fails closed while any local publisher or subscription for the topic is
    /// still registered; all processes using the topic must coordinate before
    /// removing a live ring segment.
    pub fn recreate_topic_ring_storage(&self, topic_name: &str) -> Result<(), String> {
        let topic_hash = crate::security_config::partitioned_fxhash(topic_name);
        let label = self
            .topic_name_cache
            .read()
            .unwrap()
            .get(&topic_hash)
            .cloned();
        if label
            .as_deref()
            .is_some_and(super::is_service_topic_metadata)
        {
            return Err(
                "recreate_topic_ring_storage is for ROS topics; use recreate_service_ring_storage for service rings"
                    .into(),
            );
        }
        if self
            .publisher_counts
            .lock()
            .unwrap()
            .contains_key(&topic_hash)
            || self
                .subscription_counts
                .lock()
                .unwrap()
                .contains_key(&topic_hash)
        {
            return Err(
                "cannot recreate a DDS topic ring while local publishers or subscriptions are active; destroy endpoints first"
                    .into(),
            );
        }
        let channel = super::local_channel_name(self.domain_id, topic_hash);
        crate::local::remove_ring_storage(&channel);
        crate::security_config::audit_event(
            "dds_ring_recreated",
            &format!(
                "topic={topic_name} hash={topic_hash:x} channel={channel} reason=key_rotation_or_policy_change"
            ),
        );
        self.daemon_last_response_gen.store(0, Ordering::Release);
        self.signal_graph_eventfds();
        Ok(())
    }

    /// Remove a service's request/reply rings after all local service and
    /// client endpoints were destroyed (key rotation/recreation workflow).
    pub fn recreate_service_ring_storage(&self, service_id: ServiceId) -> Result<(), String> {
        if self
            .service_server_counts
            .lock()
            .unwrap()
            .contains_key(&service_id)
            || self
                .service_client_counts
                .lock()
                .unwrap()
                .contains_key(&service_id)
        {
            return Err(
                "cannot recreate DDS service rings while local services or clients are active; destroy endpoints first"
                    .into(),
            );
        }
        let req_topic = service_request_topic(service_id);
        let res_topic = service_response_topic(service_id);
        for topic_hash in [req_topic, res_topic] {
            let channel = super::local_channel_name(self.domain_id, topic_hash);
            crate::local::remove_ring_storage(&channel);
        }
        crate::security_config::audit_event(
            "dds_ring_recreated",
            &format!(
                "service_id={service_id:x} request_topic={req_topic:x} response_topic={res_topic:x} reason=key_rotation_or_policy_change"
            ),
        );
        self.daemon_last_response_gen.store(0, Ordering::Release);
        self.signal_graph_eventfds();
        Ok(())
    }
}
