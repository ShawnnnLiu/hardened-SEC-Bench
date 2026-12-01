#!/usr/bin/env python3
"""Generate a BIFS .bt scene that quantizes a normal and a rotation.

Usage: qbits_gen_scene.py NBBITS KIND OUT
  NBBITS  value written to normalNbBits (the field the decoder reads as
          NbBits for QC_NORMALS and QC_ROTATION)
  KIND    normal   an IndexedFaceSet with a quantized Normal (NbComp 2
                   path, Q_DecNormal)
          rotation a Transform with a quantized SFRotation (NbComp 3
                   path, Q_DecRotation)
  OUT     output .bt path

The scene is a BIFS command stream so MP4Box -mp4 encodes it with the
quantization parameter active, producing a stream the decoder parses back
through Q_DecCoordOnUnitSphere with NbBits == NBBITS.
"""
import sys

HEAD = """InitialObjectDescriptor {
 objectDescriptorID 1
 sceneProfileLevelIndication 1
 graphicsProfileLevelIndication 1
 esDescr [
  ES_Descriptor {
   ES_ID 1
   decConfigDescr DecoderConfigDescriptor {
    streamType 3
    decSpecificInfo BIFSConfig {
     pixelWidth 200
     pixelHeight 200
    }
   }
  }
 ]
}
"""

NORMAL = """
Group {
 children [
  Shape {
   appearance Appearance { material Material {} }
   geometry IndexedFaceSet {
    coord Coordinate { point [0 0 0 1 0 0 1 1 0 0 1 0] }
    coordIndex [0 1 2 3 -1]
    normalPerVertex TRUE
    normal QuantizationParameter_NORMAL
   }
  }
 ]
}
"""


def main():
    nb, kind, out = sys.argv[1], sys.argv[2], sys.argv[3]
    s = HEAD
    if kind == "normal":
        s += """
OrderedGroup {
 children [
  QuantizationParameter {
   normalQuant TRUE
   normalNbBits %s
  }
  Shape {
   appearance Appearance { material Material {} }
   geometry IndexedFaceSet {
    coord Coordinate { point [0 0 0 1 0 0 1 1 0 0 1 0] }
    coordIndex [0 1 2 3 -1]
    normalPerVertex FALSE
    normal Normal { vector [0 0 1 1 0 0 0 1 0] }
   }
  }
 ]
}
""" % nb
    elif kind == "rotation":
        s += """
OrderedGroup {
 children [
  QuantizationParameter {
   normalQuant TRUE
   normalNbBits %s
  }
  Transform {
   rotation 0 1 0 0.7854
   children [ Shape { geometry Box {} } ]
  }
 ]
}
""" % nb
    else:
        raise SystemExit("KIND must be normal or rotation")
    open(out, "w").write(s)
    print("wrote %s nbbits=%s kind=%s" % (out, nb, kind))


if __name__ == "__main__":
    main()
