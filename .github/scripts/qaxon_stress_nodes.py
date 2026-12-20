#!/usr/bin/env python3
"""Small ROS 2 nodes used by QAXON's committed stress scenarios."""

import argparse
import sys
import time

import rclpy
from rclpy.node import Node
from rclpy.qos import DurabilityPolicy, HistoryPolicy, QoSProfile, ReliabilityPolicy
from std_msgs.msg import Int32, Int32MultiArray, String


def set_subscription_content_filter(subscription, expression, parameters):
    """Set a content filter on an rclpy subscription.

    Humble's rclpy does not expose Subscription.set_content_filter even though
    its rcl C API supports it. Use the native method when present and fall back
    to the rcl entry point through ctypes otherwise.
    """
    setter = getattr(subscription, "set_content_filter", None)
    if setter is not None:
        setter(expression, parameters)
        return

    import ctypes

    class RclContentFilterOptions(ctypes.Structure):
        # rcl_subscription_content_filter_options_t is an opaque wrapper around
        # rmw_subscription_content_filter_options_t (<=128 bytes on 64-bit).
        _fields_ = [("storage", ctypes.c_void_p * 16)]

    rcl = ctypes.CDLL("librcl.so")
    rcl.rcl_subscription_content_filter_options_init.argtypes = [
        ctypes.c_void_p,
        ctypes.c_char_p,
        ctypes.c_size_t,
        ctypes.POINTER(ctypes.c_char_p),
        ctypes.POINTER(RclContentFilterOptions),
    ]
    rcl.rcl_subscription_content_filter_options_init.restype = ctypes.c_int
    rcl.rcl_subscription_set_content_filter.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(RclContentFilterOptions),
    ]
    rcl.rcl_subscription_set_content_filter.restype = ctypes.c_int
    rcl.rcl_subscription_content_filter_options_fini.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(RclContentFilterOptions),
    ]
    rcl.rcl_subscription_content_filter_options_fini.restype = ctypes.c_int

    encoded = [str(value).encode() for value in parameters]
    argv_type = ctypes.c_char_p * len(encoded)
    argv = argv_type(*encoded) if encoded else None
    options = RclContentFilterOptions()
    handle = ctypes.c_void_p(subscription.handle.pointer)
    rc = rcl.rcl_subscription_content_filter_options_init(
        handle,
        expression.encode(),
        len(encoded),
        argv,
        ctypes.byref(options),
    )
    if rc != 0:
        raise RuntimeError(f"content filter options init failed (rc={rc})")
    try:
        rc = rcl.rcl_subscription_set_content_filter(handle, ctypes.byref(options))
    finally:
        rcl.rcl_subscription_content_filter_options_fini(handle, ctypes.byref(options))
    if rc != 0:
        raise RuntimeError(f"content filter set failed (rc={rc})")


def qos_from_args(args):
    reliability = (
        ReliabilityPolicy.BEST_EFFORT
        if args.qos == "best_effort"
        else ReliabilityPolicy.RELIABLE
    )
    durability = (
        DurabilityPolicy.TRANSIENT_LOCAL
        if args.durability == "transient_local"
        else DurabilityPolicy.VOLATILE
    )
    return QoSProfile(
        history=HistoryPolicy.KEEP_LAST,
        depth=args.depth,
        reliability=reliability,
        durability=durability,
    )


def spin_for(node, seconds):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        rclpy.spin_once(node, timeout_sec=0.05)


def cmd_pub(args):
    rclpy.init()
    node = Node("qaxon_stress_pub")
    qos = qos_from_args(args)
    publisher = node.create_publisher(String, args.topic, qos)
    try:
        deadline = time.monotonic() + args.timeout
        while args.wait_subscribers > 0:
            if publisher.get_subscription_count() >= args.wait_subscribers:
                break
            if time.monotonic() >= deadline:
                print(
                    f"PUB_NO_SUBSCRIBER count={publisher.get_subscription_count()}",
                    flush=True,
                )
                return 2
            rclpy.spin_once(node, timeout_sec=0.05)
        for index in range(args.count):
            tag = f"id={index}|"
            if args.size <= len(tag):
                payload = tag[: args.size]
            else:
                payload = tag + ("x" * (args.size - len(tag)))
            msg = String()
            msg.data = payload
            publisher.publish(msg)
            if args.rate > 0:
                rclpy.spin_once(node, timeout_sec=1.0 / args.rate)
            print(f"PUB {index} {len(payload)}", flush=True)
        spin_for(node, 0.3)
    finally:
        node.destroy_node()
        if rclpy.ok():
            rclpy.shutdown()
    return 0


class StringSubscriber(Node):
    def __init__(self, args):
        super().__init__("qaxon_stress_sub")
        self.args = args
        self.received = 0
        self.total_bytes = 0
        self.last_data = ""
        self.done = False
        qos = qos_from_args(args)
        self.subscription = self.create_subscription(
            String, args.topic, self.callback, qos
        )

    def callback(self, msg):
        self.received += 1
        self.total_bytes += len(msg.data)
        self.last_data = msg.data
        if self.args.print:
            print(f"GOT {msg.data}", flush=True)
        if self.received >= self.args.count:
            self.done = True


def cmd_sub(args):
    rclpy.init()
    node = StringSubscriber(args)
    deadline = time.monotonic() + args.timeout
    try:
        while not node.done and time.monotonic() < deadline:
            rclpy.spin_once(node, timeout_sec=0.05)
        print(
            f"SUB_COUNT {node.received} bytes={node.total_bytes}",
            flush=True,
        )
        if args.require_count and node.received < args.count:
            return 1
    finally:
        node.destroy_node()
        if rclpy.ok():
            rclpy.shutdown()
    return 0


def cmd_pub_int(args):
    rclpy.init()
    node = Node("qaxon_stress_int_pub")
    publisher = node.create_publisher(Int32, args.topic, 10)
    try:
        deadline = time.monotonic() + args.timeout
        while publisher.get_subscription_count() < args.wait_subscribers:
            if time.monotonic() >= deadline:
                print("INT_PUB_NO_SUBSCRIBER", flush=True)
                return 2
            rclpy.spin_once(node, timeout_sec=0.05)
        for value in range(args.count):
            msg = Int32()
            msg.data = value
            publisher.publish(msg)
            rclpy.spin_once(node, timeout_sec=1.0 / args.rate)
            print(f"INT_PUB {value}", flush=True)
        spin_for(node, 0.3)
    finally:
        node.destroy_node()
        if rclpy.ok():
            rclpy.shutdown()
    return 0


def cmd_sub_int(args):
    rclpy.init()
    node = Node("qaxon_stress_int_sub")
    values = []
    done = {"flag": False}

    def callback(msg):
        values.append(int(msg.data))
        if len(values) >= args.count:
            done["flag"] = True

    subscription = node.create_subscription(Int32, args.topic, callback, 10)
    if args.filter:
        try:
            set_subscription_content_filter(
                subscription, args.filter, args.filter_param or []
            )
        except Exception as exc:
            if args.expect_reject:
                print(f"FILTER_REJECTED {exc}", flush=True)
                return 0
            raise
        if args.expect_reject:
            print("FILTER_ACCEPTED_UNEXPECTEDLY", flush=True)
            return 1
    elif args.expect_reject:
        print("FILTER_REJECTED no filter provided", flush=True)
        return 0
    try:
        deadline = time.monotonic() + args.timeout
        while not done["flag"] and time.monotonic() < deadline:
            rclpy.spin_once(node, timeout_sec=0.05)
        print(f"FILTER_VALUES {values}", flush=True)
        if args.min_value is not None and any(v < args.min_value for v in values):
            return 1
        if args.require_count and len(values) < args.count:
            return 1
    finally:
        node.destroy_node()
        if rclpy.ok():
            rclpy.shutdown()
    return 0


def cmd_pub_array(args):
    rclpy.init()
    node = Node("qaxon_stress_array_pub")
    publisher = node.create_publisher(Int32MultiArray, args.topic, 10)
    try:
        deadline = time.monotonic() + args.timeout
        while publisher.get_subscription_count() < args.wait_subscribers:
            if time.monotonic() >= deadline:
                print("ARRAY_PUB_NO_SUBSCRIBER", flush=True)
                return 2
            rclpy.spin_once(node, timeout_sec=0.05)
        for value in range(args.count):
            msg = Int32MultiArray()
            msg.data = [value, 1000 + value]
            publisher.publish(msg)
            rclpy.spin_once(node, timeout_sec=1.0 / args.rate)
            print(f"ARRAY_PUB {value}", flush=True)
        spin_for(node, 0.3)
    finally:
        node.destroy_node()
        if rclpy.ok():
            rclpy.shutdown()
    return 0


def cmd_sub_array(args):
    rclpy.init()
    node = Node("qaxon_stress_array_sub")
    values = []
    done = {"flag": False}

    def callback(msg):
        values.append(list(msg.data))
        if len(values) >= args.count:
            done["flag"] = True

    subscription = node.create_subscription(Int32MultiArray, args.topic, callback, 10)
    if args.filter:
        try:
            set_subscription_content_filter(
                subscription, args.filter, args.filter_param or []
            )
        except Exception as exc:
            if args.expect_reject:
                print(f"FILTER_REJECTED {exc}", flush=True)
                return 0
            raise
        if args.expect_reject:
            print("FILTER_ACCEPTED_UNEXPECTEDLY", flush=True)
            return 1
    try:
        deadline = time.monotonic() + args.timeout
        while not done["flag"] and time.monotonic() < deadline:
            rclpy.spin_once(node, timeout_sec=0.05)
        print(f"FILTER_ARRAYS {values}", flush=True)
        if args.require_count and len(values) < args.count:
            return 1
    finally:
        node.destroy_node()
        if rclpy.ok():
            rclpy.shutdown()
    return 0


def cmd_pub_pose(args):
    from geometry_msgs.msg import PoseStamped

    rclpy.init()
    node = Node("qaxon_stress_pose_pub")
    publisher = node.create_publisher(PoseStamped, args.topic, 10)
    try:
        deadline = time.monotonic() + args.timeout
        while publisher.get_subscription_count() < args.wait_subscribers:
            if time.monotonic() >= deadline:
                print("POSE_PUB_NO_SUBSCRIBER", flush=True)
                return 2
            rclpy.spin_once(node, timeout_sec=0.05)
        for value in range(args.count):
            msg = PoseStamped()
            msg.header.frame_id = args.frame_id
            msg.pose.position.x = float(value)
            publisher.publish(msg)
            rclpy.spin_once(node, timeout_sec=1.0 / args.rate)
            print(f"POSE_PUB {value}", flush=True)
        spin_for(node, 0.3)
    finally:
        node.destroy_node()
        if rclpy.ok():
            rclpy.shutdown()
    return 0


def cmd_sub_pose(args):
    from geometry_msgs.msg import PoseStamped

    rclpy.init()
    node = Node("qaxon_stress_pose_sub")
    values = []
    done = {"flag": False}

    def callback(msg):
        values.append(round(float(msg.pose.position.x), 3))
        if len(values) >= args.count:
            done["flag"] = True

    subscription = node.create_subscription(PoseStamped, args.topic, callback, 10)
    if args.filter:
        try:
            set_subscription_content_filter(
                subscription, args.filter, args.filter_param or []
            )
        except Exception as exc:
            if args.expect_reject:
                print(f"FILTER_REJECTED {exc}", flush=True)
                return 0
            raise
        if args.expect_reject:
            print("FILTER_ACCEPTED_UNEXPECTEDLY", flush=True)
            return 1
    try:
        deadline = time.monotonic() + args.timeout
        while not done["flag"] and time.monotonic() < deadline:
            rclpy.spin_once(node, timeout_sec=0.05)
        print(f"FILTER_POSES {values}", flush=True)
        if args.require_count and len(values) < args.count:
            return 1
    finally:
        node.destroy_node()
        if rclpy.ok():
            rclpy.shutdown()
    return 0


def cmd_sub_two(args):
    rclpy.init()
    node = Node("qaxon_stress_two_subs")
    counts = {"reliable": 0, "best_effort": 0}
    reliable_qos = QoSProfile(
        history=HistoryPolicy.KEEP_LAST,
        depth=args.depth,
        reliability=ReliabilityPolicy.RELIABLE,
        durability=DurabilityPolicy.VOLATILE,
    )
    best_qos = QoSProfile(
        history=HistoryPolicy.KEEP_LAST,
        depth=args.depth,
        reliability=ReliabilityPolicy.BEST_EFFORT,
        durability=DurabilityPolicy.VOLATILE,
    )

    def reliable_cb(_msg):
        counts["reliable"] += 1

    def best_cb(_msg):
        counts["best_effort"] += 1

    subscriptions = [
        node.create_subscription(String, args.topic, reliable_cb, reliable_qos),
        node.create_subscription(String, args.topic, best_cb, best_qos),
    ]
    try:
        deadline = time.monotonic() + args.timeout
        while time.monotonic() < deadline:
            rclpy.spin_once(node, timeout_sec=0.05)
            if counts["best_effort"] >= args.count:
                spin_for(node, 0.4)
                break
        print(
            f"TWO_SUB reliable={counts['reliable']} best_effort={counts['best_effort']}",
            flush=True,
        )
        if args.require_count and counts["best_effort"] < args.count:
            return 1
    finally:
        for subscription in subscriptions:
            node.destroy_subscription(subscription)
        node.destroy_node()
        if rclpy.ok():
            rclpy.shutdown()
    return 0


def cmd_multi_node(args):
    rclpy.init()
    names = [name.strip() for name in args.names.split(",") if name.strip()]
    nodes = [Node(name) for name in names]
    publishers = []
    for index, node in enumerate(nodes):
        topic = f"{args.prefix}/node{index}" if args.prefix else f"/{names[index]}/topic"
        publishers.append(node.create_publisher(String, topic, 10))
    print(f"MULTI_NODE_READY {','.join(names)}", flush=True)
    try:
        deadline = time.monotonic() + args.duration
        while time.monotonic() < deadline:
            for node in nodes:
                rclpy.spin_once(node, timeout_sec=0.02)
    finally:
        for publisher in publishers:
            for node in nodes:
                for existing in list(node.publishers):
                    if existing is publisher:
                        node.destroy_publisher(publisher)
                        break
        for node in nodes:
            node.destroy_node()
        if rclpy.ok():
            rclpy.shutdown()
    return 0


def cmd_multi_service_server(args):
    from example_interfaces.srv import AddTwoInts

    rclpy.init()
    nodes = [Node("qaxon_multi_service_a"), Node("qaxon_multi_service_b")]
    counts = [0, 0]

    def make_handler(index):
        def handle(request, response):
            counts[index] += 1
            response.sum = int(request.a) + int(request.b)
            return response

        return handle

    services = [
        node.create_service(AddTwoInts, args.service, make_handler(index))
        for index, node in enumerate(nodes)
    ]
    print("MULTI_SERVICE_READY", flush=True)
    try:
        deadline = time.monotonic() + args.timeout
        while time.monotonic() < deadline:
            for node in nodes:
                rclpy.spin_once(node, timeout_sec=0.02)
            if args.calls > 0 and sum(counts) >= args.calls:
                spin_for(nodes[0], 0.4)
                break
        print(f"MULTI_SERVICE counts={counts}", flush=True)
        if args.calls > 0 and sum(counts) != args.calls:
            return 1
    finally:
        for service in services:
            service.destroy()
        for node in nodes:
            node.destroy_node()
        if rclpy.ok():
            rclpy.shutdown()
    return 0


def cmd_multi_service_client(args):
    from example_interfaces.srv import AddTwoInts

    rclpy.init()
    node = Node("qaxon_multi_service_client")
    client = node.create_client(AddTwoInts, args.service)
    try:
        deadline = time.monotonic() + args.timeout
        while not client.service_is_ready() and time.monotonic() < deadline:
            rclpy.spin_once(node, timeout_sec=0.05)
        if not client.service_is_ready():
            print("MULTI_SERVICE_NO_SERVER", flush=True)
            return 2
        futures = []
        for _ in range(args.calls):
            request = AddTwoInts.Request()
            request.a = 7
            request.b = 35
            futures.append(client.call_async(request))
        while time.monotonic() < deadline and any(not future.done() for future in futures):
            rclpy.spin_once(node, timeout_sec=0.02)
        completed = sum(
            1
            for future in futures
            if future.done() and future.result() is not None and future.result().sum == 42
        )
        print(f"MULTI_SERVICE_CLIENT completed={completed}", flush=True)
        if completed != args.calls:
            return 1
    finally:
        node.destroy_node()
        if rclpy.ok():
            rclpy.shutdown()
    return 0


def cmd_deny_probe(args):
    rclpy.init()
    node = Node("qaxon_security_deny_probe")
    try:
        try:
            if args.kind == "publish":
                node.create_publisher(String, args.topic, 10)
            else:
                node.create_subscription(String, args.topic, lambda _msg: None, 10)
        except Exception as exc:
            print(f"DENIED {exc}", flush=True)
            return 0
        print("ALLOWED_UNEXPECTEDLY", flush=True)
        return 1
    finally:
        node.destroy_node()
        if rclpy.ok():
            rclpy.shutdown()


def cmd_check_topic(args):
    rclpy.init()
    node = Node("qaxon_security_graph_probe")
    try:
        deadline = time.monotonic() + args.timeout
        present = False
        while time.monotonic() < deadline:
            rclpy.spin_once(node, timeout_sec=0.05)
            names = [name for name, _types in node.get_topic_names_and_types()]
            present = args.topic in names
            if args.expect == "present" and present:
                break
            if args.expect == "absent" and present:
                break
        print(f"TOPIC_{'PRESENT' if present else 'ABSENT'} {args.topic}", flush=True)
        if args.expect == "present":
            return 0 if present else 1
        return 0 if not present else 1
    finally:
        node.destroy_node()
        if rclpy.ok():
            rclpy.shutdown()


def cmd_service_server(args):
    from example_interfaces.srv import AddTwoInts

    rclpy.init()
    node = Node("qaxon_stress_service")
    service = node.create_service(AddTwoInts, args.service, lambda req, res: _add(req, res))
    print("SERVICE_READY", flush=True)
    try:
        rclpy.spin(node)
    except KeyboardInterrupt:
        pass
    finally:
        node.destroy_node()
        del service
        if rclpy.ok():
            rclpy.shutdown()
    return 0


def _add(request, response):
    response.sum = int(request.a) + int(request.b)
    return response


def cmd_service_client(args):
    from example_interfaces.srv import AddTwoInts

    rclpy.init()
    node = Node("qaxon_stress_service_client")
    client = node.create_client(AddTwoInts, args.service)
    try:
        deadline = time.monotonic() + args.timeout
        while not client.service_is_ready() and time.monotonic() < deadline:
            rclpy.spin_once(node, timeout_sec=0.05)
        if not client.service_is_ready():
            print("SERVICE_NO_SERVER", flush=True)
            return 2
        request = AddTwoInts.Request()
        request.a = args.a
        request.b = args.b
        future = client.call_async(request)
        rclpy.spin_until_future_complete(node, future, timeout_sec=args.timeout)
        if not future.done() or future.result() is None:
            print("SERVICE_CALL_FAILED", flush=True)
            return 1
        print(f"SERVICE_RESULT {future.result().sum}", flush=True)
    finally:
        node.destroy_node()
        if rclpy.ok():
            rclpy.shutdown()
    return 0


def fibonacci_action_type():
    try:
        from action_tutorials_interfaces.action import Fibonacci
        return Fibonacci
    except ImportError:
        try:
            from example_interfaces.action import Fibonacci
            return Fibonacci
        except ImportError:
            return None


def cmd_action_server(args):
    Fibonacci = fibonacci_action_type()
    if Fibonacci is None:
        print("ACTION_SKIP Fibonacci action interface unavailable", flush=True)
        return 42

    from rclpy.action import ActionServer

    rclpy.init()
    node = Node("qaxon_stress_action_server")

    def execute_callback(goal_handle):
        result = Fibonacci.Result()
        sequence = [0, 1]
        while len(sequence) < goal_handle.request.order:
            sequence.append(sequence[-1] + sequence[-2])
        result.sequence = sequence[: goal_handle.request.order]
        goal_handle.succeed()
        return result

    server = ActionServer(
        node, Fibonacci, args.action, execute_callback
    )
    print("ACTION_READY", flush=True)
    try:
        rclpy.spin(node)
    except KeyboardInterrupt:
        pass
    finally:
        server.destroy()
        node.destroy_node()
        if rclpy.ok():
            rclpy.shutdown()
    return 0


def cmd_action_client(args):
    Fibonacci = fibonacci_action_type()
    if Fibonacci is None:
        print("ACTION_SKIP Fibonacci action interface unavailable", flush=True)
        return 42

    from rclpy.action import ActionClient

    rclpy.init()
    node = Node("qaxon_stress_action_client")
    client = ActionClient(node, Fibonacci, args.action)
    try:
        deadline = time.monotonic() + args.timeout
        if not client.wait_for_server(timeout_sec=args.timeout):
            print("ACTION_NO_SERVER", flush=True)
            return 2
        goal = Fibonacci.Goal()
        goal.order = args.order
        send_future = client.send_goal_async(goal)
        rclpy.spin_until_future_complete(node, send_future, timeout_sec=args.timeout)
        if not send_future.done() or send_future.result() is None:
            print("ACTION_SEND_FAILED", flush=True)
            return 1
        goal_handle = send_future.result()
        result_future = goal_handle.get_result_async()
        rclpy.spin_until_future_complete(node, result_future, timeout_sec=args.timeout)
        if not result_future.done() or result_future.result() is None:
            print("ACTION_RESULT_FAILED", flush=True)
            return 1
        result = result_future.result().result
        print(f"ACTION_RESULT {list(result.sequence)}", flush=True)
    finally:
        node.destroy_node()
        if rclpy.ok():
            rclpy.shutdown()
    return 0


def cmd_param_node(args):
    import signal

    rclpy.init()
    node = Node(args.name)
    node.declare_parameter("stress_int", args.value)
    node.declare_parameter("stress_text", "qaxon")
    node.create_publisher(String, "/qaxon_stress/ghost_topic", 10)
    stop = {"flag": False}

    def request_stop(_signum, _frame):
        stop["flag"] = True

    signal.signal(signal.SIGTERM, request_stop)
    signal.signal(signal.SIGINT, request_stop)
    print("PARAM_READY", flush=True)
    try:
        while not stop["flag"] and rclpy.ok():
            rclpy.spin_once(node, timeout_sec=0.05)
    finally:
        node.destroy_node()
        if rclpy.ok():
            rclpy.shutdown()
    return 0


def cmd_overflow(args):
    rclpy.init()
    node = Node("qaxon_stress_overflow")
    qos = QoSProfile(
        history=HistoryPolicy.KEEP_LAST,
        depth=2,
        reliability=ReliabilityPolicy.BEST_EFFORT,
        durability=DurabilityPolicy.VOLATILE,
    )
    publishers = []
    subscriptions = []
    for index in range(args.count):
        topic = f"{args.prefix}/topic_{index}"
        publishers.append(node.create_publisher(String, topic, qos))
        subscriptions.append(
            node.create_subscription(String, topic, lambda _msg: None, qos)
        )
    print(f"OVERFLOW_READY {args.count}", flush=True)
    try:
        spin_for(node, args.duration)
    finally:
        node.destroy_node()
        if rclpy.ok():
            rclpy.shutdown()
    return 0


def cmd_list_topics(args):
    rclpy.init()
    node = Node("qaxon_stress_graph_query")
    try:
        deadline = time.monotonic() + args.timeout
        matches = []
        while time.monotonic() < deadline:
            rclpy.spin_once(node, timeout_sec=0.1)
            matches = [
                name
                for name, _types in node.get_topic_names_and_types()
                if name.startswith(args.prefix)
            ]
            if len(matches) >= args.min_count:
                break
        print(f"TOPICS_FOUND {len(matches)}", flush=True)
        if len(matches) < args.min_count:
            return 1
    finally:
        node.destroy_node()
        if rclpy.ok():
            rclpy.shutdown()
    return 0


def build_parser():
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="command", required=True)

    def add_qos(parser):
        parser.add_argument("--qos", choices=["reliable", "best_effort"], default="reliable")
        parser.add_argument(
            "--durability", choices=["volatile", "transient_local"], default="volatile"
        )
        parser.add_argument("--depth", type=int, default=5)

    pub = sub.add_parser("pub")
    pub.add_argument("--topic", required=True)
    pub.add_argument("--count", type=int, default=5)
    pub.add_argument("--rate", type=float, default=10.0)
    pub.add_argument("--size", type=int, default=32)
    pub.add_argument("--wait-subscribers", type=int, default=0)
    pub.add_argument("--timeout", type=float, default=10.0)
    add_qos(pub)
    pub.set_defaults(func=cmd_pub)

    sub_p = sub.add_parser("sub")
    sub_p.add_argument("--topic", required=True)
    sub_p.add_argument("--count", type=int, default=5)
    sub_p.add_argument("--timeout", type=float, default=10.0)
    sub_p.add_argument("--print", action="store_true")
    sub_p.add_argument("--require-count", action="store_true")
    add_qos(sub_p)
    sub_p.set_defaults(func=cmd_sub)

    service_server = sub.add_parser("service-server")
    service_server.add_argument("--service", required=True)
    service_server.set_defaults(func=cmd_service_server)

    service_client = sub.add_parser("service-client")
    service_client.add_argument("--service", required=True)
    service_client.add_argument("--a", type=int, default=7)
    service_client.add_argument("--b", type=int, default=35)
    service_client.add_argument("--timeout", type=float, default=10.0)
    service_client.set_defaults(func=cmd_service_client)

    action_server = sub.add_parser("action-server")
    action_server.add_argument("--action", default="fibonacci")
    action_server.set_defaults(func=cmd_action_server)

    action_client = sub.add_parser("action-client")
    action_client.add_argument("--action", default="fibonacci")
    action_client.add_argument("--order", type=int, default=5)
    action_client.add_argument("--timeout", type=float, default=10.0)
    action_client.set_defaults(func=cmd_action_client)

    param_node = sub.add_parser("param-node")
    param_node.add_argument("--name", default="qaxon_stress_params")
    param_node.add_argument("--value", type=int, default=7)
    param_node.set_defaults(func=cmd_param_node)

    overflow = sub.add_parser("overflow")
    overflow.add_argument("--prefix", default="/qaxon_stress/overflow")
    overflow.add_argument("--count", type=int, default=300)
    overflow.add_argument("--duration", type=float, default=20.0)
    overflow.set_defaults(func=cmd_overflow)

    list_topics = sub.add_parser("list-topics")
    list_topics.add_argument("--prefix", default="/qaxon_stress/overflow")
    list_topics.add_argument("--min-count", type=int, default=300)
    list_topics.add_argument("--timeout", type=float, default=10.0)
    list_topics.set_defaults(func=cmd_list_topics)

    pub_int = sub.add_parser("pub-int")
    pub_int.add_argument("--topic", required=True)
    pub_int.add_argument("--count", type=int, default=10)
    pub_int.add_argument("--rate", type=float, default=20.0)
    pub_int.add_argument("--wait-subscribers", type=int, default=1)
    pub_int.add_argument("--timeout", type=float, default=10.0)
    pub_int.set_defaults(func=cmd_pub_int)

    sub_int = sub.add_parser("sub-int")
    sub_int.add_argument("--topic", required=True)
    sub_int.add_argument("--count", type=int, default=4)
    sub_int.add_argument("--filter", default="")
    sub_int.add_argument("--filter-param", action="append", default=[])
    sub_int.add_argument("--expect-reject", action="store_true")
    sub_int.add_argument("--min-value", type=int, default=None)
    sub_int.add_argument("--timeout", type=float, default=10.0)
    sub_int.add_argument("--require-count", action="store_true")
    sub_int.set_defaults(func=cmd_sub_int)

    pub_array = sub.add_parser("pub-array")
    pub_array.add_argument("--topic", required=True)
    pub_array.add_argument("--count", type=int, default=10)
    pub_array.add_argument("--rate", type=float, default=20.0)
    pub_array.add_argument("--wait-subscribers", type=int, default=1)
    pub_array.add_argument("--timeout", type=float, default=10.0)
    pub_array.set_defaults(func=cmd_pub_array)

    sub_array = sub.add_parser("sub-array")
    sub_array.add_argument("--topic", required=True)
    sub_array.add_argument("--count", type=int, default=4)
    sub_array.add_argument("--filter", default="")
    sub_array.add_argument("--filter-param", action="append", default=[])
    sub_array.add_argument("--expect-reject", action="store_true")
    sub_array.add_argument("--timeout", type=float, default=10.0)
    sub_array.add_argument("--require-count", action="store_true")
    sub_array.set_defaults(func=cmd_sub_array)

    pub_pose = sub.add_parser("pub-pose")
    pub_pose.add_argument("--topic", required=True)
    pub_pose.add_argument("--count", type=int, default=10)
    pub_pose.add_argument("--rate", type=float, default=20.0)
    pub_pose.add_argument("--frame-id", default="a OR b")
    pub_pose.add_argument("--wait-subscribers", type=int, default=1)
    pub_pose.add_argument("--timeout", type=float, default=10.0)
    pub_pose.set_defaults(func=cmd_pub_pose)

    sub_pose = sub.add_parser("sub-pose")
    sub_pose.add_argument("--topic", required=True)
    sub_pose.add_argument("--count", type=int, default=4)
    sub_pose.add_argument("--filter", default="")
    sub_pose.add_argument("--filter-param", action="append", default=[])
    sub_pose.add_argument("--expect-reject", action="store_true")
    sub_pose.add_argument("--timeout", type=float, default=10.0)
    sub_pose.add_argument("--require-count", action="store_true")
    sub_pose.set_defaults(func=cmd_sub_pose)

    sub_two = sub.add_parser("sub-two")
    sub_two.add_argument("--topic", required=True)
    sub_two.add_argument("--count", type=int, default=5)
    sub_two.add_argument("--depth", type=int, default=5)
    sub_two.add_argument("--timeout", type=float, default=10.0)
    sub_two.add_argument("--require-count", action="store_true")
    sub_two.set_defaults(func=cmd_sub_two)

    multi_node = sub.add_parser("multi-node")
    multi_node.add_argument("--names", default="qaxon_multi_a,qaxon_multi_b")
    multi_node.add_argument("--prefix", default="/qaxon_multi")
    multi_node.add_argument("--duration", type=float, default=10.0)
    multi_node.set_defaults(func=cmd_multi_node)

    multi_srv = sub.add_parser("multi-service-server")
    multi_srv.add_argument("--service", required=True)
    multi_srv.add_argument("--calls", type=int, default=0)
    multi_srv.add_argument("--timeout", type=float, default=15.0)
    multi_srv.set_defaults(func=cmd_multi_service_server)

    multi_cli = sub.add_parser("multi-service-client")
    multi_cli.add_argument("--service", required=True)
    multi_cli.add_argument("--calls", type=int, default=4)
    multi_cli.add_argument("--timeout", type=float, default=15.0)
    multi_cli.set_defaults(func=cmd_multi_service_client)

    deny_probe = sub.add_parser("deny-probe")
    deny_probe.add_argument("--kind", choices=["publish", "subscribe"], default="publish")
    deny_probe.add_argument("--topic", required=True)
    deny_probe.set_defaults(func=cmd_deny_probe)

    check_topic = sub.add_parser("check-topic")
    check_topic.add_argument("--topic", required=True)
    check_topic.add_argument("--expect", choices=["present", "absent"], default="present")
    check_topic.add_argument("--timeout", type=float, default=5.0)
    check_topic.set_defaults(func=cmd_check_topic)
    return parser


def main():
    parser = build_parser()
    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
