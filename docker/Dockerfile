ARG ROS_DISTRO=humble
FROM ros:${ROS_DISTRO}-ros-base

ARG ROS_DISTRO
# Optional bundled QuKayDee beta profile. Leave empty for the normal build;
# use 1 and 2 for two isolated QKD endpoints.
ARG QAXON_QKD_ROLE=""
ENV DEBIAN_FRONTEND=noninteractive
SHELL ["/bin/bash", "-c"]

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    ca-certificates \
    cmake \
    curl \
    iproute2 \
    iputils-ping \
    libfastcdr-dev \
    libssl-dev \
    net-tools \
    openssl \
    pkg-config \
    procps \
    python3-colcon-common-extensions \
    ros-${ROS_DISTRO}-action-tutorials-cpp \
    ros-${ROS_DISTRO}-ament-cmake-ros \
    ros-${ROS_DISTRO}-demo-nodes-cpp \
    ros-${ROS_DISTRO}-geometry-msgs \
    ros-${ROS_DISTRO}-image-tools \
    ros-${ROS_DISTRO}-lifecycle \
    ros-${ROS_DISTRO}-pluginlib \
    ros-${ROS_DISTRO}-rclpy \
    ros-${ROS_DISTRO}-rcutils \
    ros-${ROS_DISTRO}-rmw \
    ros-${ROS_DISTRO}-rosidl-runtime-c \
    ros-${ROS_DISTRO}-rosidl-typesupport-c \
    ros-${ROS_DISTRO}-rosidl-typesupport-cpp \
    ros-${ROS_DISTRO}-rosidl-typesupport-fastrtps-c \
    ros-${ROS_DISTRO}-rosidl-typesupport-fastrtps-cpp \
    ros-${ROS_DISTRO}-rosidl-typesupport-introspection-c \
    ros-${ROS_DISTRO}-rosidl-typesupport-introspection-cpp \
    ros-${ROS_DISTRO}-sros2 \
    ros-${ROS_DISTRO}-std-msgs \
    && rm -rf /var/lib/apt/lists/*

RUN curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs \
    | sh -s -- -y --profile minimal

ENV PATH=/root/.cargo/bin:$PATH

WORKDIR /qaxon_ws/src/rmw_qaxon
COPY . .

RUN find /qaxon_ws/src -type f -exec touch {} + \
    && source /opt/ros/${ROS_DISTRO}/setup.bash \
    && cd /qaxon_ws \
    && colcon build --packages-select rmw_qaxon \
        --cmake-args -DQAXON_QKD_ROLE=${QAXON_QKD_ROLE}

ENV QAXON_DAEMON_PATH=/qaxon_ws/install/rmw_qaxon/lib/qaxon_daemon
WORKDIR /qaxon_ws

CMD ["/bin/bash"]
