use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::RwLock;

use crate::types::{
    ClientEntity, NodeId, PublisherEntity, QosProfile, ServiceEntity, ServiceId,
    SubscriptionEntity, TopicHash,
};

pub struct GraphCache {
    /// Bumped whenever the local graph changes. Remote changes are tracked by
    /// the daemon discovery generation.
    epoch: AtomicU64,
    pub local_publishers: RwLock<HashMap<TopicHash, Vec<PublisherEntity>>>,
    pub local_subscriptions: RwLock<HashMap<TopicHash, Vec<SubscriptionEntity>>>,
    pub local_services: RwLock<HashMap<ServiceId, ServiceEntity>>,
    pub local_clients: RwLock<HashMap<u64, ClientEntity>>,
    pub node_name: RwLock<String>,
    pub node_namespace: RwLock<String>,
    pub enclave: RwLock<String>,
}

impl GraphCache {
    pub fn new(node_name: &str) -> Self {
        Self {
            epoch: AtomicU64::new(1),
            local_publishers: RwLock::new(HashMap::new()),
            local_subscriptions: RwLock::new(HashMap::new()),
            local_services: RwLock::new(HashMap::new()),
            local_clients: RwLock::new(HashMap::new()),
            node_name: RwLock::new(node_name.to_string()),
            node_namespace: RwLock::new("/".to_string()),
            enclave: RwLock::new("/".to_string()),
        }
    }

    pub fn generation(&self) -> u64 {
        self.epoch.load(Ordering::Acquire)
    }

    fn bump(&self) {
        self.epoch.fetch_add(1, Ordering::AcqRel);
    }

    pub fn register_publisher(
        &self,
        topic_hash: TopicHash,
        topic_name: &str,
        topic_type: &str,
        node_id: NodeId,
        qos: QosProfile,
        gid: [u8; 16],
    ) {
        let entity = PublisherEntity {
            topic_name: topic_name.to_string(),
            topic_type: topic_type.to_string(),
            topic_hash,
            node_id,
            node_name: self.node_name.read().unwrap().clone(),
            node_namespace: self.node_namespace.read().unwrap().clone(),
            qos,
            gid,
        };
        let mut map = self.local_publishers.write().unwrap();
        // Several endpoints may publish on one topic; keep every registration
        // so graph introspection reports them all instead of only the last.
        map.entry(topic_hash).or_default().push(entity);
        drop(map);
        self.bump();
    }

    /// Remove one publisher endpoint for a topic.
    pub fn remove_one_publisher(&self, topic_hash: TopicHash) {
        if let Some(entries) = self.local_publishers.write().unwrap().get_mut(&topic_hash) {
            entries.pop();
        }
        self.bump();
    }

    /// Remove one subscription endpoint for a topic.
    pub fn remove_one_subscription(&self, topic_hash: TopicHash) {
        if let Some(entries) = self
            .local_subscriptions
            .write()
            .unwrap()
            .get_mut(&topic_hash)
        {
            entries.pop();
        }
        self.bump();
    }

    pub fn register_subscription(
        &self,
        topic_hash: TopicHash,
        topic_name: &str,
        topic_type: &str,
        node_id: NodeId,
        qos: QosProfile,
        gid: [u8; 16],
    ) {
        let entity = SubscriptionEntity {
            topic_name: topic_name.to_string(),
            topic_type: topic_type.to_string(),
            topic_hash,
            node_id,
            node_name: self.node_name.read().unwrap().clone(),
            node_namespace: self.node_namespace.read().unwrap().clone(),
            qos,
            gid,
        };
        let mut map = self.local_subscriptions.write().unwrap();
        // Several endpoints may subscribe to one topic; keep every
        // registration so graph introspection reports them all.
        map.entry(topic_hash).or_default().push(entity);
        drop(map);
        self.bump();
    }

    pub fn register_service(
        &self,
        service_id: ServiceId,
        service_name: &str,
        service_type: &str,
        node_id: NodeId,
    ) {
        self.local_services.write().unwrap().insert(
            service_id,
            ServiceEntity {
                service_name: service_name.to_string(),
                service_type: service_type.to_string(),
                service_id,
                node_id,
                node_name: self.node_name.read().unwrap().clone(),
                node_namespace: self.node_namespace.read().unwrap().clone(),
            },
        );
        self.bump();
    }

    pub fn register_client(
        &self,
        client_id: u64,
        service_name: &str,
        service_type: &str,
        node_id: NodeId,
    ) {
        self.local_clients.write().unwrap().insert(
            client_id,
            ClientEntity {
                service_name: service_name.to_string(),
                service_type: service_type.to_string(),
                client_id,
                node_id,
                node_name: self.node_name.read().unwrap().clone(),
                node_namespace: self.node_namespace.read().unwrap().clone(),
            },
        );
        self.bump();
    }
}
