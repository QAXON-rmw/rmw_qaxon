use super::Session;
use std::collections::HashMap;

impl Session {
    /// Return the effective DDS partition QoS list for this session.
    pub fn dds_partition_qos(&self) -> Result<Vec<String>, String> {
        crate::security_config::dds_partitions_checked()
    }

    /// Return the effective static endpoint DDS data-tag map.
    pub fn dds_data_tags_qos(&self) -> Result<HashMap<String, String>, String> {
        crate::security_config::dds_data_tags_checked()
    }

    fn validate_local_dds_permissions(&self) -> Result<(), String> {
        let Some(policy) = self.security_policy() else {
            return Ok(());
        };
        let tags = crate::security_config::dds_data_tags();
        let names = self.topic_name_cache.read().unwrap().clone();
        for topic_hash in self.publishers.lock().unwrap().keys() {
            if let Some(name) = names.get(topic_hash) {
                let dds_topic = crate::security_config::dds_topic_name(name);
                if !policy.allows_dds_with_sample_tags(
                    &dds_topic,
                    crate::types::AclDirection::Publish,
                    &tags,
                ) {
                    return Err(format!(
                        "DDS partition/data-tag QoS update would violate publish permission for {name}"
                    ));
                }
            }
        }
        for topic_hash in self.subscriptions.lock().unwrap().keys() {
            if let Some(name) = names.get(topic_hash) {
                let dds_topic = crate::security_config::dds_topic_name(name);
                if !policy.allows_dds_with_sample_tags(
                    &dds_topic,
                    crate::types::AclDirection::Subscribe,
                    &tags,
                ) {
                    return Err(format!(
                        "DDS partition/data-tag QoS update would violate subscribe permission for {name}"
                    ));
                }
            }
        }
        Ok(())
    }

    fn refresh_local_dds_metadata(&self) -> Result<(), String> {
        let partitions = crate::security_config::dds_partitions_checked()?;
        let tags = crate::security_config::dds_data_tags_checked()?;
        let _registration_guard = super::routing::lock_daemon_registration();
        let Some(shm) = self.daemon_shm.as_ref() else {
            return Ok(());
        };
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
                    te.set_dds_partitions(&partitions)?;
                    te.set_dds_data_tags(&tags)?;
                    changed = true;
                }
                let sub_count = (entry.sub_count as usize).min(entry.subscribed_topics.len());
                for te in &mut entry.subscribed_topics[..sub_count] {
                    te.set_dds_partitions(&partitions)?;
                    te.set_dds_data_tags(&tags)?;
                    changed = true;
                }
            }
        }
        if changed {
            shm.header()
                .generation
                .fetch_add(1, std::sync::atomic::Ordering::Release);
            crate::daemon::discovery_shm::futex_wake(&shm.header().generation);
        }
        Ok(())
    }

    /// Dynamically change the DDS partition QoS for this session/process.
    ///
    /// Requires `QAXON_DDS_DYNAMIC_PARTITIONS=1` so existing endpoints keep
    /// their data-plane topic namespace and re-match via partition metadata.
    /// Permission policies are revalidated before the change is committed.
    pub fn set_dds_partition_qos(&self, partitions: &[String]) -> Result<(), String> {
        if !crate::security_config::dds_dynamic_partitions_enabled() {
            return Err("dynamic DDS partition QoS requires QAXON_DDS_DYNAMIC_PARTITIONS=1".into());
        }
        let previous = crate::security_config::dds_partitions_checked()?;
        crate::security_config::set_runtime_dds_partitions(Some(partitions.to_vec()))?;
        if let Err(error) = self.validate_local_dds_permissions() {
            let _ = crate::security_config::set_runtime_dds_partitions(Some(previous));
            return Err(error);
        }
        if let Err(error) = self.refresh_local_dds_metadata() {
            let _ = crate::security_config::set_runtime_dds_partitions(Some(previous));
            return Err(error);
        }
        self.signal_graph_eventfds();
        Ok(())
    }

    /// Dynamically update the static endpoint DDS data-tag map.
    pub fn set_dds_data_tags_qos(&self, tags: HashMap<String, String>) -> Result<(), String> {
        if !crate::security_config::dds_dynamic_partitions_enabled() {
            return Err("dynamic DDS data-tag QoS requires QAXON_DDS_DYNAMIC_PARTITIONS=1".into());
        }
        let previous = crate::security_config::dds_data_tags_checked()?;
        crate::security_config::set_runtime_dds_data_tags(Some(tags))?;
        if let Err(error) = self.validate_local_dds_permissions() {
            let _ = crate::security_config::set_runtime_dds_data_tags(Some(previous));
            return Err(error);
        }
        if let Err(error) = self.refresh_local_dds_metadata() {
            let _ = crate::security_config::set_runtime_dds_data_tags(Some(previous));
            return Err(error);
        }
        self.signal_graph_eventfds();
        Ok(())
    }

    /// Restore environment-derived DDS partition/data-tag metadata (clears the
    /// runtime QoS override).
    pub fn clear_dds_qos_overrides(&self) -> Result<(), String> {
        crate::security_config::set_runtime_dds_partitions(None)?;
        crate::security_config::set_runtime_dds_data_tags(None)?;
        self.refresh_local_dds_metadata()?;
        self.signal_graph_eventfds();
        Ok(())
    }
}
