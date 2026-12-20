/* Small QAXON C-ABI probe used by the privileged two-host security test. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

extern int64_t qaxon_session_create(int32_t domain_id);
extern int32_t qaxon_session_destroy(uint64_t session_id);
extern char *qaxon_session_free_string(char *s);

extern int32_t qaxon_session_create_publisher(uint64_t session_id,
                                              const char *topic,
                                              const char *topic_type,
                                              int32_t reliability,
                                              int32_t history_kind,
                                              int32_t depth);
extern int32_t qaxon_session_publisher_gid(uint64_t session_id,
                                           const char *topic_name,
                                           uint8_t *gid_out);
extern int32_t qaxon_session_create_subscription(uint64_t session_id,
                                                 const char *topic,
                                                 const char *topic_type,
                                                 int32_t reliability,
                                                 int32_t history_kind,
                                                 int32_t depth,
                                                 uint64_t *initial_seq);
extern int32_t qaxon_session_take(uint64_t session_id, const char *topic,
                                  uint64_t seq, uint8_t *out,
                                  uint32_t *out_len);
extern int64_t qaxon_session_publish_with_tags(uint64_t session_id,
                                               const char *topic,
                                               const uint8_t *publisher_gid,
                                               const uint8_t *data, uint32_t len,
                                               const char *tags);
extern char *qaxon_session_sample_data_tags(uint64_t session_id,
                                            const char *topic_name, uint64_t seq);
extern int32_t qaxon_session_set_dds_partition_qos(uint64_t session_id,
                                                   const char *partitions);
extern int32_t qaxon_session_set_dds_data_tags_qos(uint64_t session_id,
                                                   const char *tags);
extern char *qaxon_session_get_dds_partition_qos(uint64_t session_id);
extern char *qaxon_session_get_dds_data_tags_qos(uint64_t session_id);
extern int32_t qaxon_session_set_publisher_dds_partition_qos(
    uint64_t session_id, const char *topic_name, const uint8_t *publisher_gid,
    const char *partitions);
extern int32_t qaxon_session_set_publisher_dds_data_tags_qos(
    uint64_t session_id, const char *topic_name, const uint8_t *publisher_gid,
    const char *tags);
extern int32_t qaxon_session_set_subscription_dds_partition_qos(
    uint64_t session_id, const char *topic_name,
    const uint8_t *subscription_gid, const char *partitions);
extern int32_t qaxon_session_set_subscription_dds_data_tags_qos(
    uint64_t session_id, const char *topic_name,
    const uint8_t *subscription_gid, const char *tags);
extern char *qaxon_session_get_publisher_dds_partition_qos(
    uint64_t session_id, const char *topic_name, const uint8_t *publisher_gid);
extern char *qaxon_session_get_publisher_dds_data_tags_qos(
    uint64_t session_id, const char *topic_name, const uint8_t *publisher_gid);
extern char *qaxon_session_get_subscription_dds_partition_qos(
    uint64_t session_id, const char *topic_name,
    const uint8_t *subscription_gid);
extern char *qaxon_session_get_subscription_dds_data_tags_qos(
    uint64_t session_id, const char *topic_name,
    const uint8_t *subscription_gid);
extern int32_t qaxon_session_subscription_gid_for_reader(
    uint64_t session_id, const char *topic_name, uint64_t reader_token,
    uint8_t *gid_out);
extern int64_t qaxon_session_create_subscription_with_qos_reader(
    uint64_t session_id, const char *topic, const char *topic_type,
    int32_t reliability, int32_t durability, int32_t history_kind,
    int32_t depth, uint64_t deadline_s, uint32_t deadline_ns,
    uint64_t lifespan_s, uint32_t lifespan_ns, int32_t liveliness,
    uint64_t liveliness_lease_s, uint32_t liveliness_lease_ns,
    uint64_t *initial_seq, uint64_t *reader_token_out);

static int check_string(const char *actual, const char *expected,
                        const char *label) {
  if (actual == NULL || strcmp(actual, expected) != 0) {
    fprintf(stderr, "probe: %s expected '%s', got '%s'\n", label, expected,
            actual ? actual : "(null)");
    return -1;
  }
  return 0;
}

static int tags_local(const char *topic, int32_t domain) {
  const char *type = "std_msgs/msg/String";
  const char *tags = "zone=alpha";
  const char payload[] = "hello";
  int64_t sid = qaxon_session_create(domain);
  if (sid <= 0)
    return 1;
  if (qaxon_session_create_publisher(sid, topic, type, 1, 1, 10) != 0)
    return 2;
  uint64_t initial_seq = 0;
  if (qaxon_session_create_subscription(sid, topic, type, 1, 1, 10,
                                        &initial_seq) < 0)
    return 3;
  int64_t seq = qaxon_session_publish_with_tags(
      (uint64_t)sid, topic, NULL, (const uint8_t *)payload,
      (uint32_t)(sizeof(payload) - 1), tags);
  if (seq < 0) {
    fprintf(stderr, "probe: local tagged publish failed\n");
    return 4;
  }
  char *stored = qaxon_session_sample_data_tags((uint64_t)sid, topic,
                                                (uint64_t)seq);
  if (check_string(stored, "zone=alpha", "sample tags") != 0) {
    qaxon_session_free_string(stored);
    return 5;
  }
  qaxon_session_free_string(stored);
  uint8_t out[64] = {0};
  uint32_t out_len = sizeof(out);
  if (qaxon_session_take((uint64_t)sid, topic, (uint64_t)seq, out, &out_len) !=
          0 ||
      out_len != sizeof(payload) - 1 ||
      memcmp(out, payload, sizeof(payload) - 1) != 0) {
    fprintf(stderr, "probe: local tagged take failed\n");
    return 6;
  }
  qaxon_session_destroy((uint64_t)sid);
  printf("TAGS_LOCAL_OK\n");
  return 0;
}

static int tags_remote_deny(const char *topic, int32_t domain) {
  const char *type = "std_msgs/msg/String";
  const char payload[] = "hello";
  int64_t sid = qaxon_session_create(domain);
  if (sid <= 0)
    return 1;
  if (qaxon_session_create_publisher(sid, topic, type, 1, 1, 10) != 0)
    return 2;
  sleep(3);
  int64_t seq = qaxon_session_publish_with_tags(
      (uint64_t)sid, topic, NULL, (const uint8_t *)payload,
      (uint32_t)(sizeof(payload) - 1), "zone=alpha");
  if (seq >= 0) {
    fprintf(stderr, "probe: tagged publish unexpectedly succeeded over broker\n");
    qaxon_session_destroy((uint64_t)sid);
    return 3;
  }
  qaxon_session_destroy((uint64_t)sid);
  printf("TAGS_REMOTE_DENIED\n");
  return 0;
}

static int capi_qos(const char *topic, int32_t domain) {
  const char *type = "std_msgs/msg/String";
  int64_t sid = qaxon_session_create(domain);
  if (sid <= 0)
    return 1;
  char *defaults = qaxon_session_get_dds_partition_qos((uint64_t)sid);
  if (defaults == NULL) {
    return 2;
  }
  qaxon_session_free_string(defaults);
  if (qaxon_session_set_dds_partition_qos((uint64_t)sid, "B,A") != 0)
    return 3;
  char *session_parts = qaxon_session_get_dds_partition_qos((uint64_t)sid);
  if (check_string(session_parts, "A,B", "session partitions") != 0) {
    qaxon_session_free_string(session_parts);
    return 4;
  }
  qaxon_session_free_string(session_parts);
  if (qaxon_session_create_publisher((uint64_t)sid, topic, type, 1, 1, 10) != 0)
    return 5;
  uint8_t pub_gid[16] = {0};
  if (qaxon_session_publisher_gid((uint64_t)sid, topic, pub_gid) != 0)
    return 6;
  if (qaxon_session_set_publisher_dds_partition_qos(
          (uint64_t)sid, topic, pub_gid, "C") != 0)
    return 7;
  char *pub_parts = qaxon_session_get_publisher_dds_partition_qos(
      (uint64_t)sid, topic, pub_gid);
  if (check_string(pub_parts, "C", "publisher partitions") != 0) {
    qaxon_session_free_string(pub_parts);
    return 8;
  }
  qaxon_session_free_string(pub_parts);
  if (qaxon_session_set_publisher_dds_data_tags_qos(
          (uint64_t)sid, topic, pub_gid, "zone=Z;class=sensor") != 0)
    return 9;
  char *pub_tags = qaxon_session_get_publisher_dds_data_tags_qos(
      (uint64_t)sid, topic, pub_gid);
  if (check_string(pub_tags, "class=sensor;zone=Z", "publisher data tags") != 0) {
    qaxon_session_free_string(pub_tags);
    return 10;
  }
  qaxon_session_free_string(pub_tags);
  session_parts = qaxon_session_get_dds_partition_qos((uint64_t)sid);
  if (check_string(session_parts, "A,B", "session partitions unchanged") != 0) {
    qaxon_session_free_string(session_parts);
    return 11;
  }
  qaxon_session_free_string(session_parts);
  uint64_t initial_seq = 0;
  uint64_t reader_token = 0;
  if (qaxon_session_create_subscription_with_qos_reader(
          (uint64_t)sid, topic, type, 1, 0, 1, 10, 0, 0, 0, 0, 0, 0, 0,
          &initial_seq, &reader_token) < 0)
    return 12;
  uint8_t sub_gid[16] = {0};
  if (qaxon_session_subscription_gid_for_reader(
          (uint64_t)sid, topic, reader_token, sub_gid) != 0)
    return 13;
  if (qaxon_session_set_subscription_dds_partition_qos(
          (uint64_t)sid, topic, sub_gid, "Q") != 0)
    return 14;
  char *sub_parts = qaxon_session_get_subscription_dds_partition_qos(
      (uint64_t)sid, topic, sub_gid);
  if (check_string(sub_parts, "Q", "subscription partitions") != 0) {
    qaxon_session_free_string(sub_parts);
    return 15;
  }
  qaxon_session_free_string(sub_parts);
  qaxon_session_destroy((uint64_t)sid);
  printf("CAPI_QOS_OK\n");
  return 0;
}

int main(int argc, char **argv) {
  if (argc < 4) {
    fprintf(stderr, "usage: %s <tags-local|tags-remote-deny|capi-qos> <topic> <domain>\n",
            argv[0]);
    return 2;
  }
  int32_t domain = (int32_t)strtol(argv[3], NULL, 10);
  if (strcmp(argv[1], "tags-local") == 0)
    return tags_local(argv[2], domain);
  if (strcmp(argv[1], "tags-remote-deny") == 0)
    return tags_remote_deny(argv[2], domain);
  if (strcmp(argv[1], "capi-qos") == 0)
    return capi_qos(argv[2], domain);
  fprintf(stderr, "unknown probe command '%s'\n", argv[1]);
  return 2;
}
