//! BG2 lifting shifts transcribed from 3GPP TS 38.212 V19.4.0 Table 5.3.2-3.
//! Values are selected by the Table 5.3.2-1 lifting-set index.

#[derive(Debug, Clone, Copy)]
pub(super) struct BaseGraphEntry {
    pub row: u8,
    pub column: u8,
    pub shifts: [u16; 8],
}

pub(super) const BG2_ENTRIES: [BaseGraphEntry; 197] = [
    BaseGraphEntry {
        row: 0,
        column: 0,
        shifts: [9, 174, 0, 72, 3, 156, 143, 145],
    },
    BaseGraphEntry {
        row: 0,
        column: 1,
        shifts: [117, 97, 0, 110, 26, 143, 19, 131],
    },
    BaseGraphEntry {
        row: 0,
        column: 2,
        shifts: [204, 166, 0, 23, 53, 14, 176, 71],
    },
    BaseGraphEntry {
        row: 0,
        column: 3,
        shifts: [26, 66, 0, 181, 35, 3, 165, 21],
    },
    BaseGraphEntry {
        row: 0,
        column: 6,
        shifts: [189, 71, 0, 95, 115, 40, 196, 23],
    },
    BaseGraphEntry {
        row: 0,
        column: 9,
        shifts: [205, 172, 0, 8, 127, 123, 13, 112],
    },
    BaseGraphEntry {
        row: 0,
        column: 10,
        shifts: [0, 0, 0, 1, 0, 0, 0, 1],
    },
    BaseGraphEntry {
        row: 0,
        column: 11,
        shifts: [0, 0, 0, 0, 0, 0, 0, 0],
    },
    BaseGraphEntry {
        row: 1,
        column: 0,
        shifts: [167, 27, 137, 53, 19, 17, 18, 142],
    },
    BaseGraphEntry {
        row: 1,
        column: 3,
        shifts: [166, 36, 124, 156, 94, 65, 27, 174],
    },
    BaseGraphEntry {
        row: 1,
        column: 4,
        shifts: [253, 48, 0, 115, 104, 63, 3, 183],
    },
    BaseGraphEntry {
        row: 1,
        column: 5,
        shifts: [125, 92, 0, 156, 66, 1, 102, 27],
    },
    BaseGraphEntry {
        row: 1,
        column: 6,
        shifts: [226, 31, 88, 115, 84, 55, 185, 96],
    },
    BaseGraphEntry {
        row: 1,
        column: 7,
        shifts: [156, 187, 0, 200, 98, 37, 17, 23],
    },
    BaseGraphEntry {
        row: 1,
        column: 8,
        shifts: [224, 185, 0, 29, 69, 171, 14, 9],
    },
    BaseGraphEntry {
        row: 1,
        column: 9,
        shifts: [252, 3, 55, 31, 50, 133, 180, 167],
    },
    BaseGraphEntry {
        row: 1,
        column: 11,
        shifts: [0, 0, 0, 0, 0, 0, 0, 0],
    },
    BaseGraphEntry {
        row: 1,
        column: 12,
        shifts: [0, 0, 0, 0, 0, 0, 0, 0],
    },
    BaseGraphEntry {
        row: 2,
        column: 0,
        shifts: [81, 25, 20, 152, 95, 98, 126, 74],
    },
    BaseGraphEntry {
        row: 2,
        column: 1,
        shifts: [114, 114, 94, 131, 106, 168, 163, 31],
    },
    BaseGraphEntry {
        row: 2,
        column: 3,
        shifts: [44, 117, 99, 46, 92, 107, 47, 3],
    },
    BaseGraphEntry {
        row: 2,
        column: 4,
        shifts: [52, 110, 9, 191, 110, 82, 183, 53],
    },
    BaseGraphEntry {
        row: 2,
        column: 8,
        shifts: [240, 114, 108, 91, 111, 142, 132, 155],
    },
    BaseGraphEntry {
        row: 2,
        column: 10,
        shifts: [1, 1, 1, 0, 1, 1, 1, 0],
    },
    BaseGraphEntry {
        row: 2,
        column: 12,
        shifts: [0, 0, 0, 0, 0, 0, 0, 0],
    },
    BaseGraphEntry {
        row: 2,
        column: 13,
        shifts: [0, 0, 0, 0, 0, 0, 0, 0],
    },
    BaseGraphEntry {
        row: 3,
        column: 1,
        shifts: [8, 136, 38, 185, 120, 53, 36, 239],
    },
    BaseGraphEntry {
        row: 3,
        column: 2,
        shifts: [58, 175, 15, 6, 121, 174, 48, 171],
    },
    BaseGraphEntry {
        row: 3,
        column: 4,
        shifts: [158, 113, 102, 36, 22, 174, 18, 95],
    },
    BaseGraphEntry {
        row: 3,
        column: 5,
        shifts: [104, 72, 146, 124, 4, 127, 111, 110],
    },
    BaseGraphEntry {
        row: 3,
        column: 6,
        shifts: [209, 123, 12, 124, 73, 17, 203, 159],
    },
    BaseGraphEntry {
        row: 3,
        column: 7,
        shifts: [54, 118, 57, 110, 49, 89, 3, 199],
    },
    BaseGraphEntry {
        row: 3,
        column: 8,
        shifts: [18, 28, 53, 156, 128, 17, 191, 43],
    },
    BaseGraphEntry {
        row: 3,
        column: 9,
        shifts: [128, 186, 46, 133, 79, 105, 160, 75],
    },
    BaseGraphEntry {
        row: 3,
        column: 10,
        shifts: [0, 0, 0, 1, 0, 0, 0, 1],
    },
    BaseGraphEntry {
        row: 3,
        column: 13,
        shifts: [0, 0, 0, 0, 0, 0, 0, 0],
    },
    BaseGraphEntry {
        row: 4,
        column: 0,
        shifts: [179, 72, 0, 200, 42, 86, 43, 29],
    },
    BaseGraphEntry {
        row: 4,
        column: 1,
        shifts: [214, 74, 136, 16, 24, 67, 27, 140],
    },
    BaseGraphEntry {
        row: 4,
        column: 11,
        shifts: [71, 29, 157, 101, 51, 83, 117, 180],
    },
    BaseGraphEntry {
        row: 4,
        column: 14,
        shifts: [0, 0, 0, 0, 0, 0, 0, 0],
    },
    BaseGraphEntry {
        row: 5,
        column: 0,
        shifts: [231, 10, 0, 185, 40, 79, 136, 121],
    },
    BaseGraphEntry {
        row: 5,
        column: 1,
        shifts: [41, 44, 131, 138, 140, 84, 49, 41],
    },
    BaseGraphEntry {
        row: 5,
        column: 5,
        shifts: [194, 121, 142, 170, 84, 35, 36, 169],
    },
    BaseGraphEntry {
        row: 5,
        column: 7,
        shifts: [159, 80, 141, 219, 137, 103, 132, 88],
    },
    BaseGraphEntry {
        row: 5,
        column: 11,
        shifts: [103, 48, 64, 193, 71, 60, 62, 207],
    },
    BaseGraphEntry {
        row: 5,
        column: 15,
        shifts: [0, 0, 0, 0, 0, 0, 0, 0],
    },
    BaseGraphEntry {
        row: 6,
        column: 0,
        shifts: [155, 129, 0, 123, 109, 47, 7, 137],
    },
    BaseGraphEntry {
        row: 6,
        column: 5,
        shifts: [228, 92, 124, 55, 87, 154, 34, 72],
    },
    BaseGraphEntry {
        row: 6,
        column: 7,
        shifts: [45, 100, 99, 31, 107, 10, 198, 172],
    },
    BaseGraphEntry {
        row: 6,
        column: 9,
        shifts: [28, 49, 45, 222, 133, 155, 168, 124],
    },
    BaseGraphEntry {
        row: 6,
        column: 11,
        shifts: [158, 184, 148, 209, 139, 29, 12, 56],
    },
    BaseGraphEntry {
        row: 6,
        column: 16,
        shifts: [0, 0, 0, 0, 0, 0, 0, 0],
    },
    BaseGraphEntry {
        row: 7,
        column: 1,
        shifts: [129, 80, 0, 103, 97, 48, 163, 86],
    },
    BaseGraphEntry {
        row: 7,
        column: 5,
        shifts: [147, 186, 45, 13, 135, 125, 78, 186],
    },
    BaseGraphEntry {
        row: 7,
        column: 7,
        shifts: [140, 16, 148, 105, 35, 24, 143, 87],
    },
    BaseGraphEntry {
        row: 7,
        column: 11,
        shifts: [3, 102, 96, 150, 108, 47, 107, 172],
    },
    BaseGraphEntry {
        row: 7,
        column: 13,
        shifts: [116, 143, 78, 181, 65, 55, 58, 154],
    },
    BaseGraphEntry {
        row: 7,
        column: 17,
        shifts: [0, 0, 0, 0, 0, 0, 0, 0],
    },
    BaseGraphEntry {
        row: 8,
        column: 0,
        shifts: [142, 118, 0, 147, 70, 53, 101, 176],
    },
    BaseGraphEntry {
        row: 8,
        column: 1,
        shifts: [94, 70, 65, 43, 69, 31, 177, 169],
    },
    BaseGraphEntry {
        row: 8,
        column: 12,
        shifts: [230, 152, 87, 152, 88, 161, 22, 225],
    },
    BaseGraphEntry {
        row: 8,
        column: 18,
        shifts: [0, 0, 0, 0, 0, 0, 0, 0],
    },
    BaseGraphEntry {
        row: 9,
        column: 1,
        shifts: [203, 28, 0, 2, 97, 104, 186, 167],
    },
    BaseGraphEntry {
        row: 9,
        column: 8,
        shifts: [205, 132, 97, 30, 40, 142, 27, 238],
    },
    BaseGraphEntry {
        row: 9,
        column: 10,
        shifts: [61, 185, 51, 184, 24, 99, 205, 48],
    },
    BaseGraphEntry {
        row: 9,
        column: 11,
        shifts: [247, 178, 85, 83, 49, 64, 81, 68],
    },
    BaseGraphEntry {
        row: 9,
        column: 19,
        shifts: [0, 0, 0, 0, 0, 0, 0, 0],
    },
    BaseGraphEntry {
        row: 10,
        column: 0,
        shifts: [11, 59, 0, 174, 46, 111, 125, 38],
    },
    BaseGraphEntry {
        row: 10,
        column: 1,
        shifts: [185, 104, 17, 150, 41, 25, 60, 217],
    },
    BaseGraphEntry {
        row: 10,
        column: 6,
        shifts: [0, 22, 156, 8, 101, 174, 177, 208],
    },
    BaseGraphEntry {
        row: 10,
        column: 7,
        shifts: [117, 52, 20, 56, 96, 23, 51, 232],
    },
    BaseGraphEntry {
        row: 10,
        column: 20,
        shifts: [0, 0, 0, 0, 0, 0, 0, 0],
    },
    BaseGraphEntry {
        row: 11,
        column: 0,
        shifts: [11, 32, 0, 99, 28, 91, 39, 178],
    },
    BaseGraphEntry {
        row: 11,
        column: 7,
        shifts: [236, 92, 7, 138, 30, 175, 29, 214],
    },
    BaseGraphEntry {
        row: 11,
        column: 9,
        shifts: [210, 174, 4, 110, 116, 24, 35, 168],
    },
    BaseGraphEntry {
        row: 11,
        column: 13,
        shifts: [56, 154, 2, 99, 64, 141, 8, 51],
    },
    BaseGraphEntry {
        row: 11,
        column: 21,
        shifts: [0, 0, 0, 0, 0, 0, 0, 0],
    },
    BaseGraphEntry {
        row: 12,
        column: 1,
        shifts: [63, 39, 0, 46, 33, 122, 18, 124],
    },
    BaseGraphEntry {
        row: 12,
        column: 3,
        shifts: [111, 93, 113, 217, 122, 11, 155, 122],
    },
    BaseGraphEntry {
        row: 12,
        column: 11,
        shifts: [14, 11, 48, 109, 131, 4, 49, 72],
    },
    BaseGraphEntry {
        row: 12,
        column: 22,
        shifts: [0, 0, 0, 0, 0, 0, 0, 0],
    },
    BaseGraphEntry {
        row: 13,
        column: 0,
        shifts: [83, 49, 0, 37, 76, 29, 32, 48],
    },
    BaseGraphEntry {
        row: 13,
        column: 1,
        shifts: [2, 125, 112, 113, 37, 91, 53, 57],
    },
    BaseGraphEntry {
        row: 13,
        column: 8,
        shifts: [38, 35, 102, 143, 62, 27, 95, 167],
    },
    BaseGraphEntry {
        row: 13,
        column: 13,
        shifts: [222, 166, 26, 140, 47, 127, 186, 219],
    },
    BaseGraphEntry {
        row: 13,
        column: 23,
        shifts: [0, 0, 0, 0, 0, 0, 0, 0],
    },
    BaseGraphEntry {
        row: 14,
        column: 1,
        shifts: [115, 19, 0, 36, 143, 11, 91, 82],
    },
    BaseGraphEntry {
        row: 14,
        column: 6,
        shifts: [145, 118, 138, 95, 51, 145, 20, 232],
    },
    BaseGraphEntry {
        row: 14,
        column: 11,
        shifts: [3, 21, 57, 40, 130, 8, 52, 204],
    },
    BaseGraphEntry {
        row: 14,
        column: 13,
        shifts: [232, 163, 27, 116, 97, 166, 109, 162],
    },
    BaseGraphEntry {
        row: 14,
        column: 24,
        shifts: [0, 0, 0, 0, 0, 0, 0, 0],
    },
    BaseGraphEntry {
        row: 15,
        column: 0,
        shifts: [51, 68, 0, 116, 139, 137, 174, 38],
    },
    BaseGraphEntry {
        row: 15,
        column: 10,
        shifts: [175, 63, 73, 200, 96, 103, 108, 217],
    },
    BaseGraphEntry {
        row: 15,
        column: 11,
        shifts: [213, 81, 99, 110, 128, 40, 102, 157],
    },
    BaseGraphEntry {
        row: 15,
        column: 25,
        shifts: [0, 0, 0, 0, 0, 0, 0, 0],
    },
    BaseGraphEntry {
        row: 16,
        column: 1,
        shifts: [203, 87, 0, 75, 48, 78, 125, 170],
    },
    BaseGraphEntry {
        row: 16,
        column: 9,
        shifts: [142, 177, 79, 158, 9, 158, 31, 23],
    },
    BaseGraphEntry {
        row: 16,
        column: 11,
        shifts: [8, 135, 111, 134, 28, 17, 54, 175],
    },
    BaseGraphEntry {
        row: 16,
        column: 12,
        shifts: [242, 64, 143, 97, 8, 165, 176, 202],
    },
    BaseGraphEntry {
        row: 16,
        column: 26,
        shifts: [0, 0, 0, 0, 0, 0, 0, 0],
    },
    BaseGraphEntry {
        row: 17,
        column: 1,
        shifts: [254, 158, 0, 48, 120, 134, 57, 196],
    },
    BaseGraphEntry {
        row: 17,
        column: 5,
        shifts: [124, 23, 24, 132, 43, 23, 201, 173],
    },
    BaseGraphEntry {
        row: 17,
        column: 11,
        shifts: [114, 9, 109, 206, 65, 62, 142, 195],
    },
    BaseGraphEntry {
        row: 17,
        column: 12,
        shifts: [64, 6, 18, 2, 42, 163, 35, 218],
    },
    BaseGraphEntry {
        row: 17,
        column: 27,
        shifts: [0, 0, 0, 0, 0, 0, 0, 0],
    },
    BaseGraphEntry {
        row: 18,
        column: 0,
        shifts: [220, 186, 0, 68, 17, 173, 129, 128],
    },
    BaseGraphEntry {
        row: 18,
        column: 6,
        shifts: [194, 6, 18, 16, 106, 31, 203, 211],
    },
    BaseGraphEntry {
        row: 18,
        column: 7,
        shifts: [50, 46, 86, 156, 142, 22, 140, 210],
    },
    BaseGraphEntry {
        row: 18,
        column: 28,
        shifts: [0, 0, 0, 0, 0, 0, 0, 0],
    },
    BaseGraphEntry {
        row: 19,
        column: 0,
        shifts: [87, 58, 0, 35, 79, 13, 110, 39],
    },
    BaseGraphEntry {
        row: 19,
        column: 1,
        shifts: [20, 42, 158, 138, 28, 135, 124, 84],
    },
    BaseGraphEntry {
        row: 19,
        column: 10,
        shifts: [185, 156, 154, 86, 41, 145, 52, 88],
    },
    BaseGraphEntry {
        row: 19,
        column: 29,
        shifts: [0, 0, 0, 0, 0, 0, 0, 0],
    },
    BaseGraphEntry {
        row: 20,
        column: 1,
        shifts: [26, 76, 0, 6, 2, 128, 196, 117],
    },
    BaseGraphEntry {
        row: 20,
        column: 4,
        shifts: [105, 61, 148, 20, 103, 52, 35, 227],
    },
    BaseGraphEntry {
        row: 20,
        column: 11,
        shifts: [29, 153, 104, 141, 78, 173, 114, 6],
    },
    BaseGraphEntry {
        row: 20,
        column: 30,
        shifts: [0, 0, 0, 0, 0, 0, 0, 0],
    },
    BaseGraphEntry {
        row: 21,
        column: 0,
        shifts: [76, 157, 0, 80, 91, 156, 10, 238],
    },
    BaseGraphEntry {
        row: 21,
        column: 8,
        shifts: [42, 175, 17, 43, 75, 166, 122, 13],
    },
    BaseGraphEntry {
        row: 21,
        column: 13,
        shifts: [210, 67, 33, 81, 81, 40, 23, 11],
    },
    BaseGraphEntry {
        row: 21,
        column: 31,
        shifts: [0, 0, 0, 0, 0, 0, 0, 0],
    },
    BaseGraphEntry {
        row: 22,
        column: 1,
        shifts: [222, 20, 0, 49, 54, 18, 202, 195],
    },
    BaseGraphEntry {
        row: 22,
        column: 2,
        shifts: [63, 52, 4, 1, 132, 163, 126, 44],
    },
    BaseGraphEntry {
        row: 22,
        column: 32,
        shifts: [0, 0, 0, 0, 0, 0, 0, 0],
    },
    BaseGraphEntry {
        row: 23,
        column: 0,
        shifts: [23, 106, 0, 156, 68, 110, 52, 5],
    },
    BaseGraphEntry {
        row: 23,
        column: 3,
        shifts: [235, 86, 75, 54, 115, 132, 170, 94],
    },
    BaseGraphEntry {
        row: 23,
        column: 5,
        shifts: [238, 95, 158, 134, 56, 150, 13, 111],
    },
    BaseGraphEntry {
        row: 23,
        column: 33,
        shifts: [0, 0, 0, 0, 0, 0, 0, 0],
    },
    BaseGraphEntry {
        row: 24,
        column: 1,
        shifts: [46, 182, 0, 153, 30, 113, 113, 81],
    },
    BaseGraphEntry {
        row: 24,
        column: 2,
        shifts: [139, 153, 69, 88, 42, 108, 161, 19],
    },
    BaseGraphEntry {
        row: 24,
        column: 9,
        shifts: [8, 64, 87, 63, 101, 61, 88, 130],
    },
    BaseGraphEntry {
        row: 24,
        column: 34,
        shifts: [0, 0, 0, 0, 0, 0, 0, 0],
    },
    BaseGraphEntry {
        row: 25,
        column: 0,
        shifts: [228, 45, 0, 211, 128, 72, 197, 66],
    },
    BaseGraphEntry {
        row: 25,
        column: 5,
        shifts: [156, 21, 65, 94, 63, 136, 194, 95],
    },
    BaseGraphEntry {
        row: 25,
        column: 35,
        shifts: [0, 0, 0, 0, 0, 0, 0, 0],
    },
    BaseGraphEntry {
        row: 26,
        column: 2,
        shifts: [29, 67, 0, 90, 142, 36, 164, 146],
    },
    BaseGraphEntry {
        row: 26,
        column: 7,
        shifts: [143, 137, 100, 6, 28, 38, 172, 66],
    },
    BaseGraphEntry {
        row: 26,
        column: 12,
        shifts: [160, 55, 13, 221, 100, 53, 49, 190],
    },
    BaseGraphEntry {
        row: 26,
        column: 13,
        shifts: [122, 85, 7, 6, 133, 145, 161, 86],
    },
    BaseGraphEntry {
        row: 26,
        column: 36,
        shifts: [0, 0, 0, 0, 0, 0, 0, 0],
    },
    BaseGraphEntry {
        row: 27,
        column: 0,
        shifts: [8, 103, 0, 27, 13, 42, 168, 64],
    },
    BaseGraphEntry {
        row: 27,
        column: 6,
        shifts: [151, 50, 32, 118, 10, 104, 193, 181],
    },
    BaseGraphEntry {
        row: 27,
        column: 37,
        shifts: [0, 0, 0, 0, 0, 0, 0, 0],
    },
    BaseGraphEntry {
        row: 28,
        column: 1,
        shifts: [98, 70, 0, 216, 106, 64, 14, 7],
    },
    BaseGraphEntry {
        row: 28,
        column: 2,
        shifts: [101, 111, 126, 212, 77, 24, 186, 144],
    },
    BaseGraphEntry {
        row: 28,
        column: 5,
        shifts: [135, 168, 110, 193, 43, 149, 46, 16],
    },
    BaseGraphEntry {
        row: 28,
        column: 38,
        shifts: [0, 0, 0, 0, 0, 0, 0, 0],
    },
    BaseGraphEntry {
        row: 29,
        column: 0,
        shifts: [18, 110, 0, 108, 133, 139, 50, 25],
    },
    BaseGraphEntry {
        row: 29,
        column: 4,
        shifts: [28, 17, 154, 61, 25, 161, 27, 57],
    },
    BaseGraphEntry {
        row: 29,
        column: 39,
        shifts: [0, 0, 0, 0, 0, 0, 0, 0],
    },
    BaseGraphEntry {
        row: 30,
        column: 2,
        shifts: [71, 120, 0, 106, 87, 84, 70, 37],
    },
    BaseGraphEntry {
        row: 30,
        column: 5,
        shifts: [240, 154, 35, 44, 56, 173, 17, 139],
    },
    BaseGraphEntry {
        row: 30,
        column: 7,
        shifts: [9, 52, 51, 185, 104, 93, 50, 221],
    },
    BaseGraphEntry {
        row: 30,
        column: 9,
        shifts: [84, 56, 134, 176, 70, 29, 6, 17],
    },
    BaseGraphEntry {
        row: 30,
        column: 40,
        shifts: [0, 0, 0, 0, 0, 0, 0, 0],
    },
    BaseGraphEntry {
        row: 31,
        column: 1,
        shifts: [106, 3, 0, 147, 80, 117, 115, 201],
    },
    BaseGraphEntry {
        row: 31,
        column: 13,
        shifts: [1, 170, 20, 182, 139, 148, 189, 46],
    },
    BaseGraphEntry {
        row: 31,
        column: 41,
        shifts: [0, 0, 0, 0, 0, 0, 0, 0],
    },
    BaseGraphEntry {
        row: 32,
        column: 0,
        shifts: [242, 84, 0, 108, 32, 116, 110, 179],
    },
    BaseGraphEntry {
        row: 32,
        column: 5,
        shifts: [44, 8, 20, 21, 89, 73, 0, 14],
    },
    BaseGraphEntry {
        row: 32,
        column: 12,
        shifts: [166, 17, 122, 110, 71, 142, 163, 116],
    },
    BaseGraphEntry {
        row: 32,
        column: 42,
        shifts: [0, 0, 0, 0, 0, 0, 0, 0],
    },
    BaseGraphEntry {
        row: 33,
        column: 2,
        shifts: [132, 165, 0, 71, 135, 105, 163, 46],
    },
    BaseGraphEntry {
        row: 33,
        column: 7,
        shifts: [164, 179, 88, 12, 6, 137, 173, 2],
    },
    BaseGraphEntry {
        row: 33,
        column: 10,
        shifts: [235, 124, 13, 109, 2, 29, 179, 106],
    },
    BaseGraphEntry {
        row: 33,
        column: 43,
        shifts: [0, 0, 0, 0, 0, 0, 0, 0],
    },
    BaseGraphEntry {
        row: 34,
        column: 0,
        shifts: [147, 173, 0, 29, 37, 11, 197, 184],
    },
    BaseGraphEntry {
        row: 34,
        column: 12,
        shifts: [85, 177, 19, 201, 25, 41, 191, 135],
    },
    BaseGraphEntry {
        row: 34,
        column: 13,
        shifts: [36, 12, 78, 69, 114, 162, 193, 141],
    },
    BaseGraphEntry {
        row: 34,
        column: 44,
        shifts: [0, 0, 0, 0, 0, 0, 0, 0],
    },
    BaseGraphEntry {
        row: 35,
        column: 1,
        shifts: [57, 77, 0, 91, 60, 126, 157, 85],
    },
    BaseGraphEntry {
        row: 35,
        column: 5,
        shifts: [40, 184, 157, 165, 137, 152, 167, 225],
    },
    BaseGraphEntry {
        row: 35,
        column: 11,
        shifts: [63, 18, 6, 55, 93, 172, 181, 175],
    },
    BaseGraphEntry {
        row: 35,
        column: 45,
        shifts: [0, 0, 0, 0, 0, 0, 0, 0],
    },
    BaseGraphEntry {
        row: 36,
        column: 0,
        shifts: [140, 25, 0, 1, 121, 73, 197, 178],
    },
    BaseGraphEntry {
        row: 36,
        column: 2,
        shifts: [38, 151, 63, 175, 129, 154, 167, 112],
    },
    BaseGraphEntry {
        row: 36,
        column: 7,
        shifts: [154, 170, 82, 83, 26, 129, 179, 106],
    },
    BaseGraphEntry {
        row: 36,
        column: 46,
        shifts: [0, 0, 0, 0, 0, 0, 0, 0],
    },
    BaseGraphEntry {
        row: 37,
        column: 10,
        shifts: [219, 37, 0, 40, 97, 167, 181, 154],
    },
    BaseGraphEntry {
        row: 37,
        column: 13,
        shifts: [151, 31, 144, 12, 56, 38, 193, 114],
    },
    BaseGraphEntry {
        row: 37,
        column: 47,
        shifts: [0, 0, 0, 0, 0, 0, 0, 0],
    },
    BaseGraphEntry {
        row: 38,
        column: 1,
        shifts: [31, 84, 0, 37, 1, 112, 157, 42],
    },
    BaseGraphEntry {
        row: 38,
        column: 5,
        shifts: [66, 151, 93, 97, 70, 7, 173, 41],
    },
    BaseGraphEntry {
        row: 38,
        column: 11,
        shifts: [38, 190, 19, 46, 1, 19, 191, 105],
    },
    BaseGraphEntry {
        row: 38,
        column: 48,
        shifts: [0, 0, 0, 0, 0, 0, 0, 0],
    },
    BaseGraphEntry {
        row: 39,
        column: 0,
        shifts: [239, 93, 0, 106, 119, 109, 181, 167],
    },
    BaseGraphEntry {
        row: 39,
        column: 7,
        shifts: [172, 132, 24, 181, 32, 6, 157, 45],
    },
    BaseGraphEntry {
        row: 39,
        column: 12,
        shifts: [34, 57, 138, 154, 142, 105, 173, 189],
    },
    BaseGraphEntry {
        row: 39,
        column: 49,
        shifts: [0, 0, 0, 0, 0, 0, 0, 0],
    },
    BaseGraphEntry {
        row: 40,
        column: 2,
        shifts: [0, 103, 0, 98, 6, 160, 193, 78],
    },
    BaseGraphEntry {
        row: 40,
        column: 10,
        shifts: [75, 107, 36, 35, 73, 156, 163, 67],
    },
    BaseGraphEntry {
        row: 40,
        column: 13,
        shifts: [120, 163, 143, 36, 102, 82, 179, 180],
    },
    BaseGraphEntry {
        row: 40,
        column: 50,
        shifts: [0, 0, 0, 0, 0, 0, 0, 0],
    },
    BaseGraphEntry {
        row: 41,
        column: 1,
        shifts: [129, 147, 0, 120, 48, 132, 191, 53],
    },
    BaseGraphEntry {
        row: 41,
        column: 5,
        shifts: [229, 7, 2, 101, 47, 6, 197, 215],
    },
    BaseGraphEntry {
        row: 41,
        column: 11,
        shifts: [118, 60, 55, 81, 19, 8, 167, 230],
    },
    BaseGraphEntry {
        row: 41,
        column: 51,
        shifts: [0, 0, 0, 0, 0, 0, 0, 0],
    },
];
