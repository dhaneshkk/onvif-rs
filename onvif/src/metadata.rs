//! Parser for ONVIF metadata streams (`vnd.onvif.metadata` over RTSP/RTP).
//!
//! Cameras with built-in analytics can stream `tt:MetadataStream` XML documents next to the
//! video: per-frame object detections (`tt:VideoAnalytics/tt:Frame`), PTZ position
//! (`tt:PTZ`) and event notifications (`tt:Event`). This is useful as a second opinion next to
//! your own detector, and for PTZ position without polling.
//!
//! The generated `schema::metadatastream` types model `tt:MetadataStream` as a single choice
//! and drop its content when deserialised, so this module reads the XML directly and keeps the
//! parts that are useful in practice.
//!
//! * [`parse`] turns one complete XML document into a [`MetadataDocument`].
//! * [`MetadataAssembler`] rebuilds documents from RTP payloads: a document may span several
//!   RTP packets and ends at the packet with the RTP marker bit set.
//!
//! Coordinates are returned in the ONVIF normalized space (x and y in `[-1, 1]`, y pointing
//! up), with any per-frame `tt:Transformation` already applied. Use
//! [`BoundingBox::to_pixels`] to map them onto a frame.

use chrono::{DateTime, FixedOffset};
use std::fmt;
use xmltree::{Element, XMLNode};

const TT: &str = "http://www.onvif.org/ver10/schema";
const WSNT: &str = "http://docs.oasis-open.org/wsn/b-2";

/// Everything found in one `tt:MetadataStream` document.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct MetadataDocument {
    pub frames: Vec<Frame>,
    pub ptz: Vec<PtzStatus>,
    pub events: Vec<Notification>,
}

/// One analytics frame (`tt:VideoAnalytics/tt:Frame`).
#[derive(Debug, Clone, PartialEq)]
pub struct Frame {
    pub utc_time: DateTime<FixedOffset>,
    /// `Source` attribute (video source token), when the camera sends it.
    pub source: Option<String>,
    pub objects: Vec<Object>,
    /// PTZ position at the time of this frame, when the camera embeds it.
    pub ptz_status: Option<PtzStatus>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Object {
    pub object_id: Option<i64>,
    pub bounding_box: Option<BoundingBox>,
    pub center_of_gravity: Option<(f64, f64)>,
    /// Class labels with likelihoods, from either `tt:Class/tt:Type` or the older
    /// `tt:Class/tt:ClassCandidate`. Sorted by likelihood, highest first.
    pub classes: Vec<ClassLikelihood>,
}

impl Object {
    /// The most likely class label, if any.
    pub fn top_class(&self) -> Option<&ClassLikelihood> {
        self.classes.first()
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct ClassLikelihood {
    pub class: String,
    pub likelihood: Option<f64>,
}

/// A box in ONVIF normalized coordinates: x and y in `[-1, 1]`, y up, so `top > bottom`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct BoundingBox {
    pub left: f64,
    pub top: f64,
    pub right: f64,
    pub bottom: f64,
}

impl BoundingBox {
    /// Pixel rectangle `(x_min, y_min, x_max, y_max)` on a `width` x `height` image with the
    /// usual top-left origin. Values are clamped to the image.
    pub fn to_pixels(&self, width: u32, height: u32) -> (f64, f64, f64, f64) {
        let (w, h) = (width as f64, height as f64);
        let x = |v: f64| ((v + 1.0) / 2.0 * w).clamp(0.0, w);
        let y = |v: f64| ((1.0 - v) / 2.0 * h).clamp(0.0, h);
        let (x0, x1) = (x(self.left), x(self.right));
        let (y0, y1) = (y(self.top), y(self.bottom));
        (x0.min(x1), y0.min(y1), x0.max(x1), y0.max(y1))
    }
}

/// PTZ position and move state (`tt:PTZStatus`), from a `tt:PTZ` block or a frame.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct PtzStatus {
    pub utc_time: Option<DateTime<FixedOffset>>,
    pub pan: Option<f64>,
    pub tilt: Option<f64>,
    pub zoom: Option<f64>,
    /// `IDLE`, `MOVING` or `UNKNOWN` for pan/tilt, as sent by the camera.
    pub pan_tilt_move: Option<String>,
    pub zoom_move: Option<String>,
}

impl PtzStatus {
    /// True when the camera reports either axis as moving. A ground-plane calibration taken at
    /// a preset is not valid while this is true.
    pub fn is_moving(&self) -> bool {
        let moving = |s: &Option<String>| s.as_deref().is_some_and(|s| s.trim() == "MOVING");
        moving(&self.pan_tilt_move) || moving(&self.zoom_move)
    }
}

/// An event from a `tt:Event` block.
#[derive(Debug, Clone, PartialEq)]
pub struct Notification {
    pub topic: String,
    pub utc_time: Option<DateTime<FixedOffset>>,
    pub property_operation: Option<String>,
    pub source: Vec<(String, String)>,
    pub data: Vec<(String, String)>,
}

impl Notification {
    /// Value of a `tt:Data/tt:SimpleItem` by name.
    pub fn data_value(&self, name: &str) -> Option<&str> {
        self.data
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum MetadataError {
    Xml(String),
    NotMetadataStream(String),
    InvalidValue(String),
    TooLarge(usize),
}

impl fmt::Display for MetadataError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            MetadataError::Xml(e) => write!(f, "invalid XML: {}", e),
            MetadataError::NotMetadataStream(name) => {
                write!(f, "expected tt:MetadataStream, found {}", name)
            }
            MetadataError::InvalidValue(e) => write!(f, "invalid value: {}", e),
            MetadataError::TooLarge(limit) => {
                write!(f, "metadata document larger than {} bytes", limit)
            }
        }
    }
}

impl std::error::Error for MetadataError {}

/// Parses one complete `tt:MetadataStream` XML document.
pub fn parse(xml: &[u8]) -> Result<MetadataDocument, MetadataError> {
    let root = Element::parse(xml).map_err(|e| MetadataError::Xml(e.to_string()))?;
    if !is(&root, TT, "MetadataStream") {
        return Err(MetadataError::NotMetadataStream(root.name));
    }

    let mut doc = MetadataDocument::default();
    for block in elements(&root) {
        if is(block, TT, "VideoAnalytics") {
            for frame in elements(block).filter(|e| is(e, TT, "Frame")) {
                doc.frames.push(parse_frame(frame)?);
            }
        } else if is(block, TT, "PTZ") {
            for status in elements(block).filter(|e| is(e, TT, "PTZStatus")) {
                doc.ptz.push(parse_ptz_status(status)?);
            }
        } else if is(block, TT, "Event") {
            for message in elements(block).filter(|e| is(e, WSNT, "NotificationMessage")) {
                doc.events.push(parse_notification(message)?);
            }
        }
    }
    Ok(doc)
}

/// Rebuilds metadata documents from RTP payloads.
///
/// Feed every RTP payload of the metadata track with its marker bit. When the marker is set
/// the buffered document is parsed and returned. Payloads that would grow a document past
/// `max_document_bytes` are dropped, the buffer is cleared and [`MetadataError::TooLarge`] is
/// returned once, so a stream that never sets the marker cannot exhaust memory.
#[derive(Debug)]
pub struct MetadataAssembler {
    buffer: Vec<u8>,
    max_document_bytes: usize,
    overflowed: bool,
}

impl Default for MetadataAssembler {
    fn default() -> Self {
        Self::new(1024 * 1024)
    }
}

impl MetadataAssembler {
    pub fn new(max_document_bytes: usize) -> Self {
        Self {
            buffer: Vec::new(),
            max_document_bytes,
            overflowed: false,
        }
    }

    pub fn push(
        &mut self,
        payload: &[u8],
        marker: bool,
    ) -> Option<Result<MetadataDocument, MetadataError>> {
        if self.overflowed {
            // Discard the rest of the oversized document.
            if marker {
                self.overflowed = false;
            }
            return None;
        }
        if self.buffer.len() + payload.len() > self.max_document_bytes {
            self.buffer.clear();
            self.overflowed = !marker;
            return Some(Err(MetadataError::TooLarge(self.max_document_bytes)));
        }
        self.buffer.extend_from_slice(payload);
        if !marker {
            return None;
        }
        let result = parse(&self.buffer);
        self.buffer.clear();
        Some(result)
    }
}

fn parse_frame(frame: &Element) -> Result<Frame, MetadataError> {
    let utc_time = required_time(frame, "UtcTime")?;
    let transform = child(frame, TT, "Transformation")
        .map(parse_transformation)
        .transpose()?
        .unwrap_or_default();

    let mut objects = Vec::new();
    for object in elements(frame).filter(|e| is(e, TT, "Object")) {
        objects.push(parse_object(object, &transform)?);
    }
    let ptz_status = child(frame, TT, "PTZStatus")
        .map(parse_ptz_status)
        .transpose()?;

    Ok(Frame {
        utc_time,
        source: frame.attributes.get("Source").cloned(),
        objects,
        ptz_status,
    })
}

/// `normalized = point * scale + translate`, as defined for `tt:Transformation`.
#[derive(Debug, Clone, Copy)]
struct Transform {
    translate: (f64, f64),
    scale: (f64, f64),
}

impl Default for Transform {
    fn default() -> Self {
        Self {
            translate: (0.0, 0.0),
            scale: (1.0, 1.0),
        }
    }
}

impl Transform {
    fn x(&self, v: f64) -> f64 {
        v * self.scale.0 + self.translate.0
    }
    fn y(&self, v: f64) -> f64 {
        v * self.scale.1 + self.translate.1
    }
}

fn parse_transformation(element: &Element) -> Result<Transform, MetadataError> {
    let mut t = Transform::default();
    if let Some(translate) = child(element, TT, "Translate") {
        t.translate = (
            opt_f64(translate, "x")?.unwrap_or(0.0),
            opt_f64(translate, "y")?.unwrap_or(0.0),
        );
    }
    if let Some(scale) = child(element, TT, "Scale") {
        t.scale = (
            opt_f64(scale, "x")?.unwrap_or(1.0),
            opt_f64(scale, "y")?.unwrap_or(1.0),
        );
    }
    Ok(t)
}

fn parse_object(object: &Element, frame_transform: &Transform) -> Result<Object, MetadataError> {
    let object_id = object
        .attributes
        .get("ObjectId")
        .map(|v| {
            v.trim()
                .parse::<i64>()
                .map_err(|_| MetadataError::InvalidValue(format!("ObjectId {:?}", v)))
        })
        .transpose()?;

    let mut bounding_box = None;
    let mut center_of_gravity = None;
    let mut classes = Vec::new();

    if let Some(appearance) = child(object, TT, "Appearance") {
        // An object may carry its own transformation, applied before the frame's.
        let object_transform = child(appearance, TT, "Transformation")
            .map(parse_transformation)
            .transpose()?;
        let map_x = |v: f64| frame_transform.x(object_transform.map_or(v, |t| t.x(v)));
        let map_y = |v: f64| frame_transform.y(object_transform.map_or(v, |t| t.y(v)));

        if let Some(shape) = child(appearance, TT, "Shape") {
            if let Some(b) = child(shape, TT, "BoundingBox") {
                bounding_box = Some(BoundingBox {
                    left: map_x(req_f64(b, "left")?),
                    top: map_y(req_f64(b, "top")?),
                    right: map_x(req_f64(b, "right")?),
                    bottom: map_y(req_f64(b, "bottom")?),
                });
            }
            if let Some(c) = child(shape, TT, "CenterOfGravity") {
                center_of_gravity = Some((map_x(req_f64(c, "x")?), map_y(req_f64(c, "y")?)));
            }
        }

        if let Some(class) = child(appearance, TT, "Class") {
            for element in elements(class) {
                if is(element, TT, "Type") {
                    classes.push(ClassLikelihood {
                        class: text(element),
                        likelihood: opt_f64(element, "Likelihood")?,
                    });
                } else if is(element, TT, "ClassCandidate") {
                    let likelihood = child(element, TT, "Likelihood")
                        .map(|l| parse_f64("Likelihood", &text(l)))
                        .transpose()?;
                    if let Some(t) = child(element, TT, "Type") {
                        classes.push(ClassLikelihood {
                            class: text(t),
                            likelihood,
                        });
                    }
                }
            }
        }
    }
    classes.sort_by(|a, b| {
        b.likelihood
            .unwrap_or(0.0)
            .partial_cmp(&a.likelihood.unwrap_or(0.0))
            .unwrap_or(std::cmp::Ordering::Equal)
    });

    Ok(Object {
        object_id,
        bounding_box,
        center_of_gravity,
        classes,
    })
}

fn parse_ptz_status(status: &Element) -> Result<PtzStatus, MetadataError> {
    let mut out = PtzStatus {
        utc_time: child(status, TT, "UtcTime")
            .map(|e| parse_time("UtcTime", &text(e)))
            .transpose()?,
        ..Default::default()
    };
    if let Some(position) = child(status, TT, "Position") {
        if let Some(pt) = child(position, TT, "PanTilt") {
            out.pan = opt_f64(pt, "x")?;
            out.tilt = opt_f64(pt, "y")?;
        }
        if let Some(zoom) = child(position, TT, "Zoom") {
            out.zoom = opt_f64(zoom, "x")?;
        }
    }
    if let Some(moves) = child(status, TT, "MoveStatus") {
        out.pan_tilt_move = child(moves, TT, "PanTilt").map(text);
        out.zoom_move = child(moves, TT, "Zoom").map(text);
    }
    Ok(out)
}

fn parse_notification(message: &Element) -> Result<Notification, MetadataError> {
    let topic = child(message, WSNT, "Topic").map(text).unwrap_or_default();
    let inner = child(message, WSNT, "Message").and_then(|m| child(m, TT, "Message"));

    let items = |name: &str| -> Vec<(String, String)> {
        inner
            .and_then(|m| child(m, TT, name))
            .map(|list| {
                elements(list)
                    .filter(|e| is(e, TT, "SimpleItem"))
                    .filter_map(|e| {
                        Some((
                            e.attributes.get("Name")?.clone(),
                            e.attributes.get("Value").cloned().unwrap_or_default(),
                        ))
                    })
                    .collect()
            })
            .unwrap_or_default()
    };

    Ok(Notification {
        topic,
        utc_time: inner
            .and_then(|m| m.attributes.get("UtcTime"))
            .map(|t| parse_time("UtcTime", t))
            .transpose()?,
        property_operation: inner.and_then(|m| m.attributes.get("PropertyOperation").cloned()),
        source: items("Source"),
        data: items("Data"),
    })
}

fn is(element: &Element, namespace: &str, name: &str) -> bool {
    element.name == name && element.namespace.as_deref() == Some(namespace)
}

fn elements(element: &Element) -> impl Iterator<Item = &Element> {
    element.children.iter().filter_map(|node| match node {
        XMLNode::Element(e) => Some(e),
        _ => None,
    })
}

fn child<'a>(element: &'a Element, namespace: &str, name: &str) -> Option<&'a Element> {
    elements(element).find(|e| is(e, namespace, name))
}

fn text(element: &Element) -> String {
    element
        .get_text()
        .map(|t| t.trim().to_string())
        .unwrap_or_default()
}

fn parse_f64(what: &str, value: &str) -> Result<f64, MetadataError> {
    value
        .trim()
        .parse::<f64>()
        .ok()
        .filter(|v| v.is_finite())
        .ok_or_else(|| MetadataError::InvalidValue(format!("{} {:?}", what, value)))
}

fn opt_f64(element: &Element, attribute: &str) -> Result<Option<f64>, MetadataError> {
    element
        .attributes
        .get(attribute)
        .map(|v| parse_f64(attribute, v))
        .transpose()
}

fn req_f64(element: &Element, attribute: &str) -> Result<f64, MetadataError> {
    opt_f64(element, attribute)?.ok_or_else(|| {
        MetadataError::InvalidValue(format!("{} is missing {}", element.name, attribute))
    })
}

fn parse_time(what: &str, value: &str) -> Result<DateTime<FixedOffset>, MetadataError> {
    DateTime::parse_from_rfc3339(value.trim())
        .map_err(|_| MetadataError::InvalidValue(format!("{} {:?}", what, value)))
}

fn required_time(
    element: &Element,
    attribute: &str,
) -> Result<DateTime<FixedOffset>, MetadataError> {
    let value = element.attributes.get(attribute).ok_or_else(|| {
        MetadataError::InvalidValue(format!("{} is missing {}", element.name, attribute))
    })?;
    parse_time(attribute, value)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<tt:MetadataStream xmlns:tt="http://www.onvif.org/ver10/schema"
                   xmlns:wsnt="http://docs.oasis-open.org/wsn/b-2"
                   xmlns:tns1="http://www.onvif.org/ver10/topics">
  <tt:VideoAnalytics>
    <tt:Frame UtcTime="2026-11-29T10:00:00.120Z" Source="VideoSource_1">
      <tt:Object ObjectId="17">
        <tt:Appearance>
          <tt:Shape>
            <tt:BoundingBox left="-0.5" top="0.5" right="0.0" bottom="-0.5"/>
            <tt:CenterOfGravity x="-0.25" y="0.0"/>
          </tt:Shape>
          <tt:Class>
            <tt:Type Likelihood="0.35">Vehicle</tt:Type>
            <tt:Type Likelihood="0.91">Human</tt:Type>
          </tt:Class>
        </tt:Appearance>
      </tt:Object>
      <tt:Object ObjectId="18">
        <tt:Appearance>
          <tt:Class>
            <tt:ClassCandidate><tt:Type>Animal</tt:Type><tt:Likelihood>0.6</tt:Likelihood></tt:ClassCandidate>
          </tt:Class>
        </tt:Appearance>
      </tt:Object>
    </tt:Frame>
    <tt:Frame UtcTime="2026-11-29T10:00:00.220Z">
      <tt:PTZStatus>
        <tt:Position><tt:PanTilt x="0.1" y="-0.2"/><tt:Zoom x="0.3"/></tt:Position>
        <tt:MoveStatus><tt:PanTilt>MOVING</tt:PanTilt><tt:Zoom>IDLE</tt:Zoom></tt:MoveStatus>
      </tt:PTZStatus>
    </tt:Frame>
  </tt:VideoAnalytics>
  <tt:PTZ>
    <tt:PTZStatus>
      <tt:Position><tt:PanTilt x="0.5" y="0.25"/><tt:Zoom x="0"/></tt:Position>
      <tt:MoveStatus><tt:PanTilt>IDLE</tt:PanTilt><tt:Zoom>IDLE</tt:Zoom></tt:MoveStatus>
      <tt:UtcTime>2026-11-29T10:00:00Z</tt:UtcTime>
    </tt:PTZStatus>
  </tt:PTZ>
  <tt:Event>
    <wsnt:NotificationMessage>
      <wsnt:Topic Dialect="http://www.onvif.org/ver10/tev/topicExpression/ConcreteSet">tns1:VideoSource/GlobalSceneChange/ImagingService</wsnt:Topic>
      <wsnt:Message>
        <tt:Message UtcTime="2026-11-29T10:00:00Z" PropertyOperation="Changed">
          <tt:Source><tt:SimpleItem Name="Source" Value="VideoSource_1"/></tt:Source>
          <tt:Data><tt:SimpleItem Name="State" Value="true"/></tt:Data>
        </tt:Message>
      </wsnt:Message>
    </wsnt:NotificationMessage>
  </tt:Event>
</tt:MetadataStream>"#;

    #[test]
    fn parses_frames_objects_ptz_and_events() {
        let doc = parse(SAMPLE.as_bytes()).unwrap();

        assert_eq!(doc.frames.len(), 2);
        let frame = &doc.frames[0];
        assert_eq!(frame.source.as_deref(), Some("VideoSource_1"));
        assert_eq!(frame.utc_time.timestamp_subsec_millis(), 120);
        assert_eq!(frame.objects.len(), 2);

        let person = &frame.objects[0];
        assert_eq!(person.object_id, Some(17));
        assert_eq!(person.top_class().unwrap().class, "Human");
        assert_eq!(person.top_class().unwrap().likelihood, Some(0.91));
        assert_eq!(
            person.bounding_box.unwrap(),
            BoundingBox {
                left: -0.5,
                top: 0.5,
                right: 0.0,
                bottom: -0.5
            }
        );
        assert_eq!(person.center_of_gravity, Some((-0.25, 0.0)));

        let animal = &frame.objects[1];
        assert_eq!(animal.top_class().unwrap().class, "Animal");
        assert_eq!(animal.top_class().unwrap().likelihood, Some(0.6));
        assert!(animal.bounding_box.is_none());

        let frame_ptz = doc.frames[1].ptz_status.as_ref().unwrap();
        assert!(frame_ptz.is_moving());

        assert_eq!(doc.ptz.len(), 1);
        let ptz = &doc.ptz[0];
        assert_eq!(
            (ptz.pan, ptz.tilt, ptz.zoom),
            (Some(0.5), Some(0.25), Some(0.0))
        );
        assert!(!ptz.is_moving());
        assert!(ptz.utc_time.is_some());

        assert_eq!(doc.events.len(), 1);
        let event = &doc.events[0];
        assert_eq!(
            event.topic,
            "tns1:VideoSource/GlobalSceneChange/ImagingService"
        );
        assert_eq!(event.property_operation.as_deref(), Some("Changed"));
        assert_eq!(event.data_value("State"), Some("true"));
        assert_eq!(
            event.source,
            vec![("Source".into(), "VideoSource_1".into())]
        );
    }

    #[test]
    fn applies_frame_and_object_transformations() {
        // Pixel coordinates on a 1920x1080 frame, mapped to normalized space by the camera's
        // Transformation: x_n = x * 2/1920 - 1, y_n = y * -2/1080 + 1.
        let xml = r#"<tt:MetadataStream xmlns:tt="http://www.onvif.org/ver10/schema">
          <tt:VideoAnalytics>
            <tt:Frame UtcTime="2026-11-29T10:00:00Z">
              <tt:Transformation>
                <tt:Translate x="-1.0" y="1.0"/>
                <tt:Scale x="0.0010416666666666667" y="-0.001851851851851852"/>
              </tt:Transformation>
              <tt:Object ObjectId="1">
                <tt:Appearance><tt:Shape>
                  <tt:BoundingBox left="480" top="270" right="960" bottom="810"/>
                  <tt:CenterOfGravity x="720" y="540"/>
                </tt:Shape></tt:Appearance>
              </tt:Object>
            </tt:Frame>
          </tt:VideoAnalytics>
        </tt:MetadataStream>"#;
        let doc = parse(xml.as_bytes()).unwrap();
        let object = &doc.frames[0].objects[0];
        let b = object.bounding_box.unwrap();
        let close = |a: f64, b: f64| (a - b).abs() < 1e-9;
        assert!(close(b.left, -0.5) && close(b.right, 0.0), "{:?}", b);
        assert!(close(b.top, 0.5) && close(b.bottom, -0.5), "{:?}", b);
        let (cx, cy) = object.center_of_gravity.unwrap();
        assert!(close(cx, -0.25) && close(cy, 0.0));

        // And back to pixels.
        let (x0, y0, x1, y1) = b.to_pixels(1920, 1080);
        assert!(close(x0, 480.0) && close(y0, 270.0) && close(x1, 960.0) && close(y1, 810.0));
    }

    #[test]
    fn rejects_other_documents_and_bad_values() {
        assert!(matches!(
            parse(br#"<tt:Other xmlns:tt="http://www.onvif.org/ver10/schema"/>"#),
            Err(MetadataError::NotMetadataStream(_))
        ));
        assert!(matches!(
            parse(br#"<MetadataStream/>"#),
            Err(MetadataError::NotMetadataStream(_))
        ));
        assert!(matches!(parse(b"<tt:Metadata"), Err(MetadataError::Xml(_))));
        let bad_box = r#"<tt:MetadataStream xmlns:tt="http://www.onvif.org/ver10/schema"><tt:VideoAnalytics>
            <tt:Frame UtcTime="2026-11-29T10:00:00Z"><tt:Object><tt:Appearance><tt:Shape>
            <tt:BoundingBox left="NaN" top="1" right="1" bottom="0"/></tt:Shape></tt:Appearance></tt:Object></tt:Frame>
            </tt:VideoAnalytics></tt:MetadataStream>"#;
        assert!(matches!(
            parse(bad_box.as_bytes()),
            Err(MetadataError::InvalidValue(_))
        ));
        let no_time = r#"<tt:MetadataStream xmlns:tt="http://www.onvif.org/ver10/schema"><tt:VideoAnalytics><tt:Frame/></tt:VideoAnalytics></tt:MetadataStream>"#;
        assert!(matches!(
            parse(no_time.as_bytes()),
            Err(MetadataError::InvalidValue(_))
        ));
    }

    #[test]
    fn assembles_documents_split_across_rtp_packets() {
        let bytes = SAMPLE.as_bytes();
        let mut assembler = MetadataAssembler::default();
        let chunks: Vec<&[u8]> = bytes.chunks(97).collect();
        for (i, chunk) in chunks.iter().enumerate() {
            let last = i == chunks.len() - 1;
            let out = assembler.push(chunk, last);
            if last {
                let doc = out.unwrap().unwrap();
                assert_eq!(doc.frames.len(), 2);
            } else {
                assert!(out.is_none());
            }
        }
        // The assembler is ready for the next document.
        let doc = assembler.push(bytes, true).unwrap().unwrap();
        assert_eq!(doc.events.len(), 1);
    }

    #[test]
    fn drops_oversized_documents_and_recovers() {
        let mut assembler = MetadataAssembler::new(128);
        assert!(assembler.push(&[b' '; 100], false).is_none());
        assert_eq!(
            assembler.push(&[b' '; 100], false),
            Some(Err(MetadataError::TooLarge(128)))
        );
        // The rest of that document is discarded silently, up to its marker.
        assert!(assembler.push(&[b' '; 100], false).is_none());
        assert!(assembler.push(&[b' '; 100], true).is_none());
        let small = br#"<tt:MetadataStream xmlns:tt="http://www.onvif.org/ver10/schema"/>"#;
        assert_eq!(
            assembler.push(small, true),
            Some(Ok(MetadataDocument::default()))
        );
    }
}
