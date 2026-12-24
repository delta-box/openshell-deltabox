// SPDX-License-Identifier: Apache-2.0

#![allow(
    clippy::all,
    clippy::pedantic,
    clippy::nursery,
    dead_code,
    unused_qualifications
)]

pub mod openshell {
    pub mod options {
        pub mod v1 {
            tonic::include_proto!("openshell.options.v1");
        }
    }
    pub mod extension {
        pub mod v1 {
            tonic::include_proto!("openshell.extension.v1");
        }
    }
    pub mod datamodel {
        pub mod v1 {
            tonic::include_proto!("openshell.datamodel.v1");
        }
    }
    pub mod sandbox {
        pub mod v1 {
            tonic::include_proto!("openshell.sandbox.v1");
        }
        pub mod backend {
            pub mod v1 {
                tonic::include_proto!("openshell.sandbox.backend.v1");
            }
        }
        pub mod protocol {
            pub mod v1 {
                tonic::include_proto!("openshell.sandbox.protocol.v1");
            }
        }
    }
    pub mod compute {
        pub mod v1 {
            tonic::include_proto!("openshell.compute.v1");
        }
    }
}
