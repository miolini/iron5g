//! BG1 lifting shifts transcribed from 3GPP TS 38.212 V19.4.0 Table 5.3.2-2.
//! Values are selected by the Table 5.3.2-1 lifting-set index.

use super::ldpc_bg2_table::BaseGraphEntry;

pub(super) const BG1_ENTRIES: [BaseGraphEntry; 316] = [
    BaseGraphEntry {
        row: 0,
        column: 0,
        shifts: [250, 307, 73, 223, 211, 294, 0, 135],
    },
    BaseGraphEntry {
        row: 0,
        column: 1,
        shifts: [69, 19, 15, 16, 198, 118, 0, 227],
    },
    BaseGraphEntry {
        row: 0,
        column: 2,
        shifts: [226, 50, 103, 94, 188, 167, 0, 126],
    },
    BaseGraphEntry {
        row: 0,
        column: 3,
        shifts: [159, 369, 49, 91, 186, 330, 0, 134],
    },
    BaseGraphEntry {
        row: 0,
        column: 5,
        shifts: [100, 181, 240, 74, 219, 207, 0, 84],
    },
    BaseGraphEntry {
        row: 0,
        column: 6,
        shifts: [10, 216, 39, 10, 4, 165, 0, 83],
    },
    BaseGraphEntry {
        row: 0,
        column: 9,
        shifts: [59, 317, 15, 0, 29, 243, 0, 53],
    },
    BaseGraphEntry {
        row: 0,
        column: 10,
        shifts: [229, 288, 162, 205, 144, 250, 0, 225],
    },
    BaseGraphEntry {
        row: 0,
        column: 11,
        shifts: [110, 109, 215, 216, 116, 1, 0, 205],
    },
    BaseGraphEntry {
        row: 0,
        column: 12,
        shifts: [191, 17, 164, 21, 216, 339, 0, 128],
    },
    BaseGraphEntry {
        row: 0,
        column: 13,
        shifts: [9, 357, 133, 215, 115, 201, 0, 75],
    },
    BaseGraphEntry {
        row: 0,
        column: 15,
        shifts: [195, 215, 298, 14, 233, 53, 0, 135],
    },
    BaseGraphEntry {
        row: 0,
        column: 16,
        shifts: [23, 106, 110, 70, 144, 347, 0, 217],
    },
    BaseGraphEntry {
        row: 0,
        column: 18,
        shifts: [190, 242, 113, 141, 95, 304, 0, 220],
    },
    BaseGraphEntry {
        row: 0,
        column: 19,
        shifts: [35, 180, 16, 198, 216, 167, 0, 90],
    },
    BaseGraphEntry {
        row: 0,
        column: 20,
        shifts: [239, 330, 189, 104, 73, 47, 0, 105],
    },
    BaseGraphEntry {
        row: 0,
        column: 21,
        shifts: [31, 346, 32, 81, 261, 188, 0, 137],
    },
    BaseGraphEntry {
        row: 0,
        column: 22,
        shifts: [1, 1, 1, 1, 1, 1, 0, 1],
    },
    BaseGraphEntry {
        row: 0,
        column: 23,
        shifts: [0, 0, 0, 0, 0, 0, 0, 0],
    },
    BaseGraphEntry {
        row: 1,
        column: 0,
        shifts: [2, 76, 303, 141, 179, 77, 22, 96],
    },
    BaseGraphEntry {
        row: 1,
        column: 2,
        shifts: [239, 76, 294, 45, 162, 225, 11, 236],
    },
    BaseGraphEntry {
        row: 1,
        column: 3,
        shifts: [117, 73, 27, 151, 223, 96, 124, 136],
    },
    BaseGraphEntry {
        row: 1,
        column: 4,
        shifts: [124, 288, 261, 46, 256, 338, 0, 221],
    },
    BaseGraphEntry {
        row: 1,
        column: 5,
        shifts: [71, 144, 161, 119, 160, 268, 10, 128],
    },
    BaseGraphEntry {
        row: 1,
        column: 7,
        shifts: [222, 331, 133, 157, 76, 112, 0, 92],
    },
    BaseGraphEntry {
        row: 1,
        column: 8,
        shifts: [104, 331, 4, 133, 202, 302, 0, 172],
    },
    BaseGraphEntry {
        row: 1,
        column: 9,
        shifts: [173, 178, 80, 87, 117, 50, 2, 56],
    },
    BaseGraphEntry {
        row: 1,
        column: 11,
        shifts: [220, 295, 129, 206, 109, 167, 16, 11],
    },
    BaseGraphEntry {
        row: 1,
        column: 12,
        shifts: [102, 342, 300, 93, 15, 253, 60, 189],
    },
    BaseGraphEntry {
        row: 1,
        column: 14,
        shifts: [109, 217, 76, 79, 72, 334, 0, 95],
    },
    BaseGraphEntry {
        row: 1,
        column: 15,
        shifts: [132, 99, 266, 9, 152, 242, 6, 85],
    },
    BaseGraphEntry {
        row: 1,
        column: 16,
        shifts: [142, 354, 72, 118, 158, 257, 30, 153],
    },
    BaseGraphEntry {
        row: 1,
        column: 17,
        shifts: [155, 114, 83, 194, 147, 133, 0, 87],
    },
    BaseGraphEntry {
        row: 1,
        column: 19,
        shifts: [255, 331, 260, 31, 156, 9, 168, 163],
    },
    BaseGraphEntry {
        row: 1,
        column: 21,
        shifts: [28, 112, 301, 187, 119, 302, 31, 216],
    },
    BaseGraphEntry {
        row: 1,
        column: 22,
        shifts: [0, 0, 0, 0, 0, 0, 105, 0],
    },
    BaseGraphEntry {
        row: 1,
        column: 23,
        shifts: [0, 0, 0, 0, 0, 0, 0, 0],
    },
    BaseGraphEntry {
        row: 1,
        column: 24,
        shifts: [0, 0, 0, 0, 0, 0, 0, 0],
    },
    BaseGraphEntry {
        row: 2,
        column: 0,
        shifts: [106, 205, 68, 207, 258, 226, 132, 189],
    },
    BaseGraphEntry {
        row: 2,
        column: 1,
        shifts: [111, 250, 7, 203, 167, 35, 37, 4],
    },
    BaseGraphEntry {
        row: 2,
        column: 2,
        shifts: [185, 328, 80, 31, 220, 213, 21, 225],
    },
    BaseGraphEntry {
        row: 2,
        column: 4,
        shifts: [63, 332, 280, 176, 133, 302, 180, 151],
    },
    BaseGraphEntry {
        row: 2,
        column: 5,
        shifts: [117, 256, 38, 180, 243, 111, 4, 236],
    },
    BaseGraphEntry {
        row: 2,
        column: 6,
        shifts: [93, 161, 227, 186, 202, 265, 149, 117],
    },
    BaseGraphEntry {
        row: 2,
        column: 7,
        shifts: [229, 267, 202, 95, 218, 128, 48, 179],
    },
    BaseGraphEntry {
        row: 2,
        column: 8,
        shifts: [177, 160, 200, 153, 63, 237, 38, 92],
    },
    BaseGraphEntry {
        row: 2,
        column: 9,
        shifts: [95, 63, 71, 177, 0, 294, 122, 24],
    },
    BaseGraphEntry {
        row: 2,
        column: 10,
        shifts: [39, 129, 106, 70, 3, 127, 195, 68],
    },
    BaseGraphEntry {
        row: 2,
        column: 13,
        shifts: [142, 200, 295, 77, 74, 110, 155, 6],
    },
    BaseGraphEntry {
        row: 2,
        column: 14,
        shifts: [225, 88, 283, 214, 229, 286, 28, 101],
    },
    BaseGraphEntry {
        row: 2,
        column: 15,
        shifts: [225, 53, 301, 77, 0, 125, 85, 33],
    },
    BaseGraphEntry {
        row: 2,
        column: 17,
        shifts: [245, 131, 184, 198, 216, 131, 47, 96],
    },
    BaseGraphEntry {
        row: 2,
        column: 18,
        shifts: [205, 240, 246, 117, 269, 163, 179, 125],
    },
    BaseGraphEntry {
        row: 2,
        column: 19,
        shifts: [251, 205, 230, 223, 200, 210, 42, 67],
    },
    BaseGraphEntry {
        row: 2,
        column: 20,
        shifts: [117, 13, 276, 90, 234, 7, 66, 230],
    },
    BaseGraphEntry {
        row: 2,
        column: 24,
        shifts: [0, 0, 0, 0, 0, 0, 0, 0],
    },
    BaseGraphEntry {
        row: 2,
        column: 25,
        shifts: [0, 0, 0, 0, 0, 0, 0, 0],
    },
    BaseGraphEntry {
        row: 3,
        column: 0,
        shifts: [121, 276, 220, 201, 187, 97, 4, 128],
    },
    BaseGraphEntry {
        row: 3,
        column: 1,
        shifts: [89, 87, 208, 18, 145, 94, 6, 23],
    },
    BaseGraphEntry {
        row: 3,
        column: 3,
        shifts: [84, 0, 30, 165, 166, 49, 33, 162],
    },
    BaseGraphEntry {
        row: 3,
        column: 4,
        shifts: [20, 275, 197, 5, 108, 279, 113, 220],
    },
    BaseGraphEntry {
        row: 3,
        column: 6,
        shifts: [150, 199, 61, 45, 82, 139, 49, 43],
    },
    BaseGraphEntry {
        row: 3,
        column: 7,
        shifts: [131, 153, 175, 142, 132, 166, 21, 186],
    },
    BaseGraphEntry {
        row: 3,
        column: 8,
        shifts: [243, 56, 79, 16, 197, 91, 6, 96],
    },
    BaseGraphEntry {
        row: 3,
        column: 10,
        shifts: [136, 132, 281, 34, 41, 106, 151, 1],
    },
    BaseGraphEntry {
        row: 3,
        column: 11,
        shifts: [86, 305, 303, 155, 162, 246, 83, 216],
    },
    BaseGraphEntry {
        row: 3,
        column: 12,
        shifts: [246, 231, 253, 213, 57, 345, 154, 22],
    },
    BaseGraphEntry {
        row: 3,
        column: 13,
        shifts: [219, 341, 164, 147, 36, 269, 87, 24],
    },
    BaseGraphEntry {
        row: 3,
        column: 14,
        shifts: [211, 212, 53, 69, 115, 185, 5, 167],
    },
    BaseGraphEntry {
        row: 3,
        column: 16,
        shifts: [240, 304, 44, 96, 242, 249, 92, 200],
    },
    BaseGraphEntry {
        row: 3,
        column: 17,
        shifts: [76, 300, 28, 74, 165, 215, 173, 32],
    },
    BaseGraphEntry {
        row: 3,
        column: 18,
        shifts: [244, 271, 77, 99, 0, 143, 120, 235],
    },
    BaseGraphEntry {
        row: 3,
        column: 20,
        shifts: [144, 39, 319, 30, 113, 121, 2, 172],
    },
    BaseGraphEntry {
        row: 3,
        column: 21,
        shifts: [12, 357, 68, 158, 108, 121, 142, 219],
    },
    BaseGraphEntry {
        row: 3,
        column: 22,
        shifts: [1, 1, 1, 1, 1, 1, 0, 1],
    },
    BaseGraphEntry {
        row: 3,
        column: 25,
        shifts: [0, 0, 0, 0, 0, 0, 0, 0],
    },
    BaseGraphEntry {
        row: 4,
        column: 0,
        shifts: [157, 332, 233, 170, 246, 42, 24, 64],
    },
    BaseGraphEntry {
        row: 4,
        column: 1,
        shifts: [102, 181, 205, 10, 235, 256, 204, 211],
    },
    BaseGraphEntry {
        row: 4,
        column: 26,
        shifts: [0, 0, 0, 0, 0, 0, 0, 0],
    },
    BaseGraphEntry {
        row: 5,
        column: 0,
        shifts: [205, 195, 83, 164, 261, 219, 185, 2],
    },
    BaseGraphEntry {
        row: 5,
        column: 1,
        shifts: [236, 14, 292, 59, 181, 130, 100, 171],
    },
    BaseGraphEntry {
        row: 5,
        column: 3,
        shifts: [194, 115, 50, 86, 72, 251, 24, 47],
    },
    BaseGraphEntry {
        row: 5,
        column: 12,
        shifts: [231, 166, 318, 80, 283, 322, 65, 143],
    },
    BaseGraphEntry {
        row: 5,
        column: 16,
        shifts: [28, 241, 201, 182, 254, 295, 207, 210],
    },
    BaseGraphEntry {
        row: 5,
        column: 21,
        shifts: [123, 51, 267, 130, 79, 258, 161, 180],
    },
    BaseGraphEntry {
        row: 5,
        column: 22,
        shifts: [115, 157, 279, 153, 144, 283, 72, 180],
    },
    BaseGraphEntry {
        row: 5,
        column: 27,
        shifts: [0, 0, 0, 0, 0, 0, 0, 0],
    },
    BaseGraphEntry {
        row: 6,
        column: 0,
        shifts: [183, 278, 289, 158, 80, 294, 6, 199],
    },
    BaseGraphEntry {
        row: 6,
        column: 6,
        shifts: [22, 257, 21, 119, 144, 73, 27, 22],
    },
    BaseGraphEntry {
        row: 6,
        column: 10,
        shifts: [28, 1, 293, 113, 169, 330, 163, 23],
    },
    BaseGraphEntry {
        row: 6,
        column: 11,
        shifts: [67, 351, 13, 21, 90, 99, 50, 100],
    },
    BaseGraphEntry {
        row: 6,
        column: 13,
        shifts: [244, 92, 232, 63, 59, 172, 48, 92],
    },
    BaseGraphEntry {
        row: 6,
        column: 17,
        shifts: [11, 253, 302, 51, 177, 150, 24, 207],
    },
    BaseGraphEntry {
        row: 6,
        column: 18,
        shifts: [157, 18, 138, 136, 151, 284, 38, 52],
    },
    BaseGraphEntry {
        row: 6,
        column: 20,
        shifts: [211, 225, 235, 116, 108, 305, 91, 13],
    },
    BaseGraphEntry {
        row: 6,
        column: 28,
        shifts: [0, 0, 0, 0, 0, 0, 0, 0],
    },
    BaseGraphEntry {
        row: 7,
        column: 0,
        shifts: [220, 9, 12, 17, 169, 3, 145, 77],
    },
    BaseGraphEntry {
        row: 7,
        column: 1,
        shifts: [44, 62, 88, 76, 189, 103, 88, 146],
    },
    BaseGraphEntry {
        row: 7,
        column: 4,
        shifts: [159, 316, 207, 104, 154, 224, 112, 209],
    },
    BaseGraphEntry {
        row: 7,
        column: 7,
        shifts: [31, 333, 50, 100, 184, 297, 153, 32],
    },
    BaseGraphEntry {
        row: 7,
        column: 8,
        shifts: [167, 290, 25, 150, 104, 215, 159, 166],
    },
    BaseGraphEntry {
        row: 7,
        column: 14,
        shifts: [104, 114, 76, 158, 164, 39, 76, 18],
    },
    BaseGraphEntry {
        row: 7,
        column: 29,
        shifts: [0, 0, 0, 0, 0, 0, 0, 0],
    },
    BaseGraphEntry {
        row: 8,
        column: 0,
        shifts: [112, 307, 295, 33, 54, 348, 172, 181],
    },
    BaseGraphEntry {
        row: 8,
        column: 1,
        shifts: [4, 179, 133, 95, 0, 75, 2, 105],
    },
    BaseGraphEntry {
        row: 8,
        column: 3,
        shifts: [7, 165, 130, 4, 252, 22, 131, 141],
    },
    BaseGraphEntry {
        row: 8,
        column: 12,
        shifts: [211, 18, 231, 217, 41, 312, 141, 223],
    },
    BaseGraphEntry {
        row: 8,
        column: 16,
        shifts: [102, 39, 296, 204, 98, 224, 96, 177],
    },
    BaseGraphEntry {
        row: 8,
        column: 19,
        shifts: [164, 224, 110, 39, 46, 17, 99, 145],
    },
    BaseGraphEntry {
        row: 8,
        column: 21,
        shifts: [109, 368, 269, 58, 15, 59, 101, 199],
    },
    BaseGraphEntry {
        row: 8,
        column: 22,
        shifts: [241, 67, 245, 44, 230, 314, 35, 153],
    },
    BaseGraphEntry {
        row: 8,
        column: 24,
        shifts: [90, 170, 154, 201, 54, 244, 116, 38],
    },
    BaseGraphEntry {
        row: 8,
        column: 30,
        shifts: [0, 0, 0, 0, 0, 0, 0, 0],
    },
    BaseGraphEntry {
        row: 9,
        column: 0,
        shifts: [103, 366, 189, 9, 162, 156, 6, 169],
    },
    BaseGraphEntry {
        row: 9,
        column: 1,
        shifts: [182, 232, 244, 37, 159, 88, 10, 12],
    },
    BaseGraphEntry {
        row: 9,
        column: 10,
        shifts: [109, 321, 36, 213, 93, 293, 145, 206],
    },
    BaseGraphEntry {
        row: 9,
        column: 11,
        shifts: [21, 133, 286, 105, 134, 111, 53, 221],
    },
    BaseGraphEntry {
        row: 9,
        column: 13,
        shifts: [142, 57, 151, 89, 45, 92, 201, 17],
    },
    BaseGraphEntry {
        row: 9,
        column: 17,
        shifts: [14, 303, 267, 185, 132, 152, 4, 212],
    },
    BaseGraphEntry {
        row: 9,
        column: 18,
        shifts: [61, 63, 135, 109, 76, 23, 164, 92],
    },
    BaseGraphEntry {
        row: 9,
        column: 20,
        shifts: [216, 82, 209, 218, 209, 337, 173, 205],
    },
    BaseGraphEntry {
        row: 9,
        column: 31,
        shifts: [0, 0, 0, 0, 0, 0, 0, 0],
    },
    BaseGraphEntry {
        row: 10,
        column: 1,
        shifts: [98, 101, 14, 82, 178, 175, 126, 116],
    },
    BaseGraphEntry {
        row: 10,
        column: 2,
        shifts: [149, 339, 80, 165, 1, 253, 77, 151],
    },
    BaseGraphEntry {
        row: 10,
        column: 4,
        shifts: [167, 274, 211, 174, 28, 27, 156, 70],
    },
    BaseGraphEntry {
        row: 10,
        column: 7,
        shifts: [160, 111, 75, 19, 267, 231, 16, 230],
    },
    BaseGraphEntry {
        row: 10,
        column: 8,
        shifts: [49, 383, 161, 194, 234, 49, 12, 115],
    },
    BaseGraphEntry {
        row: 10,
        column: 14,
        shifts: [58, 354, 311, 103, 201, 267, 70, 84],
    },
    BaseGraphEntry {
        row: 10,
        column: 32,
        shifts: [0, 0, 0, 0, 0, 0, 0, 0],
    },
    BaseGraphEntry {
        row: 11,
        column: 0,
        shifts: [77, 48, 16, 52, 55, 25, 184, 45],
    },
    BaseGraphEntry {
        row: 11,
        column: 1,
        shifts: [41, 102, 147, 11, 23, 322, 194, 115],
    },
    BaseGraphEntry {
        row: 11,
        column: 12,
        shifts: [83, 8, 290, 2, 274, 200, 123, 134],
    },
    BaseGraphEntry {
        row: 11,
        column: 16,
        shifts: [182, 47, 289, 35, 181, 351, 16, 1],
    },
    BaseGraphEntry {
        row: 11,
        column: 21,
        shifts: [78, 188, 177, 32, 273, 166, 104, 152],
    },
    BaseGraphEntry {
        row: 11,
        column: 22,
        shifts: [252, 334, 43, 84, 39, 338, 109, 165],
    },
    BaseGraphEntry {
        row: 11,
        column: 23,
        shifts: [22, 115, 280, 201, 26, 192, 124, 107],
    },
    BaseGraphEntry {
        row: 11,
        column: 33,
        shifts: [0, 0, 0, 0, 0, 0, 0, 0],
    },
    BaseGraphEntry {
        row: 12,
        column: 0,
        shifts: [160, 77, 229, 142, 225, 123, 6, 186],
    },
    BaseGraphEntry {
        row: 12,
        column: 1,
        shifts: [42, 186, 235, 175, 162, 217, 20, 215],
    },
    BaseGraphEntry {
        row: 12,
        column: 10,
        shifts: [21, 174, 169, 136, 244, 142, 203, 124],
    },
    BaseGraphEntry {
        row: 12,
        column: 11,
        shifts: [32, 232, 48, 3, 151, 110, 153, 180],
    },
    BaseGraphEntry {
        row: 12,
        column: 13,
        shifts: [234, 50, 105, 28, 238, 176, 104, 98],
    },
    BaseGraphEntry {
        row: 12,
        column: 18,
        shifts: [7, 74, 52, 182, 243, 76, 207, 80],
    },
    BaseGraphEntry {
        row: 12,
        column: 34,
        shifts: [0, 0, 0, 0, 0, 0, 0, 0],
    },
    BaseGraphEntry {
        row: 13,
        column: 0,
        shifts: [177, 313, 39, 81, 231, 311, 52, 220],
    },
    BaseGraphEntry {
        row: 13,
        column: 3,
        shifts: [248, 177, 302, 56, 0, 251, 147, 185],
    },
    BaseGraphEntry {
        row: 13,
        column: 7,
        shifts: [151, 266, 303, 72, 216, 265, 1, 154],
    },
    BaseGraphEntry {
        row: 13,
        column: 20,
        shifts: [185, 115, 160, 217, 47, 94, 16, 178],
    },
    BaseGraphEntry {
        row: 13,
        column: 23,
        shifts: [62, 370, 37, 78, 36, 81, 46, 150],
    },
    BaseGraphEntry {
        row: 13,
        column: 35,
        shifts: [0, 0, 0, 0, 0, 0, 0, 0],
    },
    BaseGraphEntry {
        row: 14,
        column: 0,
        shifts: [206, 142, 78, 14, 0, 22, 1, 124],
    },
    BaseGraphEntry {
        row: 14,
        column: 12,
        shifts: [55, 248, 299, 175, 186, 322, 202, 144],
    },
    BaseGraphEntry {
        row: 14,
        column: 15,
        shifts: [206, 137, 54, 211, 253, 277, 118, 182],
    },
    BaseGraphEntry {
        row: 14,
        column: 16,
        shifts: [127, 89, 61, 191, 16, 156, 130, 95],
    },
    BaseGraphEntry {
        row: 14,
        column: 17,
        shifts: [16, 347, 179, 51, 0, 66, 1, 72],
    },
    BaseGraphEntry {
        row: 14,
        column: 21,
        shifts: [229, 12, 258, 43, 79, 78, 2, 76],
    },
    BaseGraphEntry {
        row: 14,
        column: 36,
        shifts: [0, 0, 0, 0, 0, 0, 0, 0],
    },
    BaseGraphEntry {
        row: 15,
        column: 0,
        shifts: [40, 241, 229, 90, 170, 176, 173, 39],
    },
    BaseGraphEntry {
        row: 15,
        column: 1,
        shifts: [96, 2, 290, 120, 0, 348, 6, 138],
    },
    BaseGraphEntry {
        row: 15,
        column: 10,
        shifts: [65, 210, 60, 131, 183, 15, 81, 220],
    },
    BaseGraphEntry {
        row: 15,
        column: 13,
        shifts: [63, 318, 130, 209, 108, 81, 182, 173],
    },
    BaseGraphEntry {
        row: 15,
        column: 18,
        shifts: [75, 55, 184, 209, 68, 176, 53, 142],
    },
    BaseGraphEntry {
        row: 15,
        column: 25,
        shifts: [179, 269, 51, 81, 64, 113, 46, 49],
    },
    BaseGraphEntry {
        row: 15,
        column: 37,
        shifts: [0, 0, 0, 0, 0, 0, 0, 0],
    },
    BaseGraphEntry {
        row: 16,
        column: 1,
        shifts: [64, 13, 69, 154, 270, 190, 88, 78],
    },
    BaseGraphEntry {
        row: 16,
        column: 3,
        shifts: [49, 338, 140, 164, 13, 293, 198, 152],
    },
    BaseGraphEntry {
        row: 16,
        column: 11,
        shifts: [49, 57, 45, 43, 99, 332, 160, 84],
    },
    BaseGraphEntry {
        row: 16,
        column: 20,
        shifts: [51, 289, 115, 189, 54, 331, 122, 5],
    },
    BaseGraphEntry {
        row: 16,
        column: 22,
        shifts: [154, 57, 300, 101, 0, 114, 182, 205],
    },
    BaseGraphEntry {
        row: 16,
        column: 38,
        shifts: [0, 0, 0, 0, 0, 0, 0, 0],
    },
    BaseGraphEntry {
        row: 17,
        column: 0,
        shifts: [7, 260, 257, 56, 153, 110, 91, 183],
    },
    BaseGraphEntry {
        row: 17,
        column: 14,
        shifts: [164, 303, 147, 110, 137, 228, 184, 112],
    },
    BaseGraphEntry {
        row: 17,
        column: 16,
        shifts: [59, 81, 128, 200, 0, 247, 30, 106],
    },
    BaseGraphEntry {
        row: 17,
        column: 17,
        shifts: [1, 358, 51, 63, 0, 116, 3, 219],
    },
    BaseGraphEntry {
        row: 17,
        column: 21,
        shifts: [144, 375, 228, 4, 162, 190, 155, 129],
    },
    BaseGraphEntry {
        row: 17,
        column: 39,
        shifts: [0, 0, 0, 0, 0, 0, 0, 0],
    },
    BaseGraphEntry {
        row: 18,
        column: 1,
        shifts: [42, 130, 260, 199, 161, 47, 1, 183],
    },
    BaseGraphEntry {
        row: 18,
        column: 12,
        shifts: [233, 163, 294, 110, 151, 286, 41, 215],
    },
    BaseGraphEntry {
        row: 18,
        column: 13,
        shifts: [8, 280, 291, 200, 0, 246, 167, 180],
    },
    BaseGraphEntry {
        row: 18,
        column: 18,
        shifts: [155, 132, 141, 143, 241, 181, 68, 143],
    },
    BaseGraphEntry {
        row: 18,
        column: 19,
        shifts: [147, 4, 295, 186, 144, 73, 148, 14],
    },
    BaseGraphEntry {
        row: 18,
        column: 40,
        shifts: [0, 0, 0, 0, 0, 0, 0, 0],
    },
    BaseGraphEntry {
        row: 19,
        column: 0,
        shifts: [60, 145, 64, 8, 0, 87, 12, 179],
    },
    BaseGraphEntry {
        row: 19,
        column: 1,
        shifts: [73, 213, 181, 6, 0, 110, 6, 108],
    },
    BaseGraphEntry {
        row: 19,
        column: 7,
        shifts: [72, 344, 101, 103, 118, 147, 166, 159],
    },
    BaseGraphEntry {
        row: 19,
        column: 8,
        shifts: [127, 242, 270, 198, 144, 258, 184, 138],
    },
    BaseGraphEntry {
        row: 19,
        column: 10,
        shifts: [224, 197, 41, 8, 0, 204, 191, 196],
    },
    BaseGraphEntry {
        row: 19,
        column: 41,
        shifts: [0, 0, 0, 0, 0, 0, 0, 0],
    },
    BaseGraphEntry {
        row: 20,
        column: 0,
        shifts: [151, 187, 301, 105, 265, 89, 6, 77],
    },
    BaseGraphEntry {
        row: 20,
        column: 3,
        shifts: [186, 206, 162, 210, 81, 65, 12, 187],
    },
    BaseGraphEntry {
        row: 20,
        column: 9,
        shifts: [217, 264, 40, 121, 90, 155, 15, 203],
    },
    BaseGraphEntry {
        row: 20,
        column: 11,
        shifts: [47, 341, 130, 214, 144, 244, 5, 167],
    },
    BaseGraphEntry {
        row: 20,
        column: 22,
        shifts: [160, 59, 10, 183, 228, 30, 30, 130],
    },
    BaseGraphEntry {
        row: 20,
        column: 42,
        shifts: [0, 0, 0, 0, 0, 0, 0, 0],
    },
    BaseGraphEntry {
        row: 21,
        column: 1,
        shifts: [249, 205, 79, 192, 64, 162, 6, 197],
    },
    BaseGraphEntry {
        row: 21,
        column: 5,
        shifts: [121, 102, 175, 131, 46, 264, 86, 122],
    },
    BaseGraphEntry {
        row: 21,
        column: 16,
        shifts: [109, 328, 132, 220, 266, 346, 96, 215],
    },
    BaseGraphEntry {
        row: 21,
        column: 20,
        shifts: [131, 213, 283, 50, 9, 143, 42, 65],
    },
    BaseGraphEntry {
        row: 21,
        column: 21,
        shifts: [171, 97, 103, 106, 18, 109, 199, 216],
    },
    BaseGraphEntry {
        row: 21,
        column: 43,
        shifts: [0, 0, 0, 0, 0, 0, 0, 0],
    },
    BaseGraphEntry {
        row: 22,
        column: 0,
        shifts: [64, 30, 177, 53, 72, 280, 44, 25],
    },
    BaseGraphEntry {
        row: 22,
        column: 12,
        shifts: [142, 11, 20, 0, 189, 157, 58, 47],
    },
    BaseGraphEntry {
        row: 22,
        column: 13,
        shifts: [188, 233, 55, 3, 72, 236, 130, 126],
    },
    BaseGraphEntry {
        row: 22,
        column: 17,
        shifts: [158, 22, 316, 148, 257, 113, 131, 178],
    },
    BaseGraphEntry {
        row: 22,
        column: 44,
        shifts: [0, 0, 0, 0, 0, 0, 0, 0],
    },
    BaseGraphEntry {
        row: 23,
        column: 1,
        shifts: [156, 24, 249, 88, 180, 18, 45, 185],
    },
    BaseGraphEntry {
        row: 23,
        column: 2,
        shifts: [147, 89, 50, 203, 0, 6, 18, 127],
    },
    BaseGraphEntry {
        row: 23,
        column: 10,
        shifts: [170, 61, 133, 168, 0, 181, 132, 117],
    },
    BaseGraphEntry {
        row: 23,
        column: 18,
        shifts: [152, 27, 105, 122, 165, 304, 100, 199],
    },
    BaseGraphEntry {
        row: 23,
        column: 45,
        shifts: [0, 0, 0, 0, 0, 0, 0, 0],
    },
    BaseGraphEntry {
        row: 24,
        column: 0,
        shifts: [112, 298, 289, 49, 236, 38, 9, 32],
    },
    BaseGraphEntry {
        row: 24,
        column: 3,
        shifts: [86, 158, 280, 157, 199, 170, 125, 178],
    },
    BaseGraphEntry {
        row: 24,
        column: 4,
        shifts: [236, 235, 110, 64, 0, 249, 191, 2],
    },
    BaseGraphEntry {
        row: 24,
        column: 11,
        shifts: [116, 339, 187, 193, 266, 288, 28, 156],
    },
    BaseGraphEntry {
        row: 24,
        column: 22,
        shifts: [222, 234, 281, 124, 0, 194, 6, 58],
    },
    BaseGraphEntry {
        row: 24,
        column: 46,
        shifts: [0, 0, 0, 0, 0, 0, 0, 0],
    },
    BaseGraphEntry {
        row: 25,
        column: 1,
        shifts: [23, 72, 172, 1, 205, 279, 4, 27],
    },
    BaseGraphEntry {
        row: 25,
        column: 6,
        shifts: [136, 17, 295, 166, 0, 255, 74, 141],
    },
    BaseGraphEntry {
        row: 25,
        column: 7,
        shifts: [116, 383, 96, 65, 0, 111, 16, 11],
    },
    BaseGraphEntry {
        row: 25,
        column: 14,
        shifts: [182, 312, 46, 81, 183, 54, 28, 181],
    },
    BaseGraphEntry {
        row: 25,
        column: 47,
        shifts: [0, 0, 0, 0, 0, 0, 0, 0],
    },
    BaseGraphEntry {
        row: 26,
        column: 0,
        shifts: [195, 71, 270, 107, 0, 325, 21, 163],
    },
    BaseGraphEntry {
        row: 26,
        column: 2,
        shifts: [243, 81, 110, 176, 0, 326, 142, 131],
    },
    BaseGraphEntry {
        row: 26,
        column: 4,
        shifts: [215, 76, 318, 212, 0, 226, 192, 169],
    },
    BaseGraphEntry {
        row: 26,
        column: 15,
        shifts: [61, 136, 67, 127, 277, 99, 197, 98],
    },
    BaseGraphEntry {
        row: 26,
        column: 48,
        shifts: [0, 0, 0, 0, 0, 0, 0, 0],
    },
    BaseGraphEntry {
        row: 27,
        column: 1,
        shifts: [25, 194, 210, 208, 45, 91, 98, 165],
    },
    BaseGraphEntry {
        row: 27,
        column: 6,
        shifts: [104, 194, 29, 141, 36, 326, 140, 232],
    },
    BaseGraphEntry {
        row: 27,
        column: 8,
        shifts: [194, 101, 304, 174, 72, 268, 22, 9],
    },
    BaseGraphEntry {
        row: 27,
        column: 49,
        shifts: [0, 0, 0, 0, 0, 0, 0, 0],
    },
    BaseGraphEntry {
        row: 28,
        column: 0,
        shifts: [128, 222, 11, 146, 275, 102, 4, 32],
    },
    BaseGraphEntry {
        row: 28,
        column: 4,
        shifts: [165, 19, 293, 153, 0, 1, 1, 43],
    },
    BaseGraphEntry {
        row: 28,
        column: 19,
        shifts: [181, 244, 50, 217, 155, 40, 40, 200],
    },
    BaseGraphEntry {
        row: 28,
        column: 21,
        shifts: [63, 274, 234, 114, 62, 167, 93, 205],
    },
    BaseGraphEntry {
        row: 28,
        column: 50,
        shifts: [0, 0, 0, 0, 0, 0, 0, 0],
    },
    BaseGraphEntry {
        row: 29,
        column: 1,
        shifts: [86, 252, 27, 150, 0, 273, 92, 232],
    },
    BaseGraphEntry {
        row: 29,
        column: 14,
        shifts: [236, 5, 308, 11, 180, 104, 136, 32],
    },
    BaseGraphEntry {
        row: 29,
        column: 18,
        shifts: [84, 147, 117, 53, 0, 243, 106, 118],
    },
    BaseGraphEntry {
        row: 29,
        column: 25,
        shifts: [6, 78, 29, 68, 42, 107, 6, 103],
    },
    BaseGraphEntry {
        row: 29,
        column: 51,
        shifts: [0, 0, 0, 0, 0, 0, 0, 0],
    },
    BaseGraphEntry {
        row: 30,
        column: 0,
        shifts: [216, 159, 91, 34, 0, 171, 2, 170],
    },
    BaseGraphEntry {
        row: 30,
        column: 10,
        shifts: [73, 229, 23, 130, 90, 16, 88, 199],
    },
    BaseGraphEntry {
        row: 30,
        column: 13,
        shifts: [120, 260, 105, 210, 252, 95, 112, 26],
    },
    BaseGraphEntry {
        row: 30,
        column: 24,
        shifts: [9, 90, 135, 123, 173, 212, 20, 105],
    },
    BaseGraphEntry {
        row: 30,
        column: 52,
        shifts: [0, 0, 0, 0, 0, 0, 0, 0],
    },
    BaseGraphEntry {
        row: 31,
        column: 1,
        shifts: [95, 100, 222, 175, 144, 101, 4, 73],
    },
    BaseGraphEntry {
        row: 31,
        column: 7,
        shifts: [177, 215, 308, 49, 144, 297, 49, 149],
    },
    BaseGraphEntry {
        row: 31,
        column: 22,
        shifts: [172, 258, 66, 177, 166, 279, 125, 175],
    },
    BaseGraphEntry {
        row: 31,
        column: 25,
        shifts: [61, 256, 162, 128, 19, 222, 194, 108],
    },
    BaseGraphEntry {
        row: 31,
        column: 53,
        shifts: [0, 0, 0, 0, 0, 0, 0, 0],
    },
    BaseGraphEntry {
        row: 32,
        column: 0,
        shifts: [221, 102, 210, 192, 0, 351, 6, 103],
    },
    BaseGraphEntry {
        row: 32,
        column: 12,
        shifts: [112, 201, 22, 209, 211, 265, 126, 110],
    },
    BaseGraphEntry {
        row: 32,
        column: 14,
        shifts: [199, 175, 271, 58, 36, 338, 63, 151],
    },
    BaseGraphEntry {
        row: 32,
        column: 24,
        shifts: [121, 287, 217, 30, 162, 83, 20, 211],
    },
    BaseGraphEntry {
        row: 32,
        column: 54,
        shifts: [0, 0, 0, 0, 0, 0, 0, 0],
    },
    BaseGraphEntry {
        row: 33,
        column: 1,
        shifts: [2, 323, 170, 114, 0, 56, 10, 199],
    },
    BaseGraphEntry {
        row: 33,
        column: 2,
        shifts: [187, 8, 20, 49, 0, 304, 30, 132],
    },
    BaseGraphEntry {
        row: 33,
        column: 11,
        shifts: [41, 361, 140, 161, 76, 141, 6, 172],
    },
    BaseGraphEntry {
        row: 33,
        column: 21,
        shifts: [211, 105, 33, 137, 18, 101, 92, 65],
    },
    BaseGraphEntry {
        row: 33,
        column: 55,
        shifts: [0, 0, 0, 0, 0, 0, 0, 0],
    },
    BaseGraphEntry {
        row: 34,
        column: 0,
        shifts: [127, 230, 187, 82, 197, 60, 4, 161],
    },
    BaseGraphEntry {
        row: 34,
        column: 7,
        shifts: [167, 148, 296, 186, 0, 320, 153, 237],
    },
    BaseGraphEntry {
        row: 34,
        column: 15,
        shifts: [164, 202, 5, 68, 108, 112, 197, 142],
    },
    BaseGraphEntry {
        row: 34,
        column: 17,
        shifts: [159, 312, 44, 150, 0, 54, 155, 180],
    },
    BaseGraphEntry {
        row: 34,
        column: 56,
        shifts: [0, 0, 0, 0, 0, 0, 0, 0],
    },
    BaseGraphEntry {
        row: 35,
        column: 1,
        shifts: [161, 320, 207, 192, 199, 100, 4, 231],
    },
    BaseGraphEntry {
        row: 35,
        column: 6,
        shifts: [197, 335, 158, 173, 278, 210, 45, 174],
    },
    BaseGraphEntry {
        row: 35,
        column: 12,
        shifts: [207, 2, 55, 26, 0, 195, 168, 145],
    },
    BaseGraphEntry {
        row: 35,
        column: 22,
        shifts: [103, 266, 285, 187, 205, 268, 185, 100],
    },
    BaseGraphEntry {
        row: 35,
        column: 57,
        shifts: [0, 0, 0, 0, 0, 0, 0, 0],
    },
    BaseGraphEntry {
        row: 36,
        column: 0,
        shifts: [37, 210, 259, 222, 216, 135, 6, 11],
    },
    BaseGraphEntry {
        row: 36,
        column: 14,
        shifts: [105, 313, 179, 157, 16, 15, 200, 207],
    },
    BaseGraphEntry {
        row: 36,
        column: 15,
        shifts: [51, 297, 178, 0, 0, 35, 177, 42],
    },
    BaseGraphEntry {
        row: 36,
        column: 18,
        shifts: [120, 21, 160, 6, 0, 188, 43, 100],
    },
    BaseGraphEntry {
        row: 36,
        column: 58,
        shifts: [0, 0, 0, 0, 0, 0, 0, 0],
    },
    BaseGraphEntry {
        row: 37,
        column: 1,
        shifts: [198, 269, 298, 81, 72, 319, 82, 59],
    },
    BaseGraphEntry {
        row: 37,
        column: 13,
        shifts: [220, 82, 15, 195, 144, 236, 2, 204],
    },
    BaseGraphEntry {
        row: 37,
        column: 23,
        shifts: [122, 115, 115, 138, 0, 85, 135, 161],
    },
    BaseGraphEntry {
        row: 37,
        column: 59,
        shifts: [0, 0, 0, 0, 0, 0, 0, 0],
    },
    BaseGraphEntry {
        row: 38,
        column: 0,
        shifts: [167, 185, 151, 123, 190, 164, 91, 121],
    },
    BaseGraphEntry {
        row: 38,
        column: 9,
        shifts: [151, 177, 179, 90, 0, 196, 64, 90],
    },
    BaseGraphEntry {
        row: 38,
        column: 10,
        shifts: [157, 289, 64, 73, 0, 209, 198, 26],
    },
    BaseGraphEntry {
        row: 38,
        column: 12,
        shifts: [163, 214, 181, 10, 0, 246, 100, 140],
    },
    BaseGraphEntry {
        row: 38,
        column: 60,
        shifts: [0, 0, 0, 0, 0, 0, 0, 0],
    },
    BaseGraphEntry {
        row: 39,
        column: 1,
        shifts: [173, 258, 102, 12, 153, 236, 4, 115],
    },
    BaseGraphEntry {
        row: 39,
        column: 3,
        shifts: [139, 93, 77, 77, 0, 264, 28, 188],
    },
    BaseGraphEntry {
        row: 39,
        column: 7,
        shifts: [149, 346, 192, 49, 165, 37, 109, 168],
    },
    BaseGraphEntry {
        row: 39,
        column: 19,
        shifts: [0, 297, 208, 114, 117, 272, 188, 52],
    },
    BaseGraphEntry {
        row: 39,
        column: 61,
        shifts: [0, 0, 0, 0, 0, 0, 0, 0],
    },
    BaseGraphEntry {
        row: 40,
        column: 0,
        shifts: [157, 175, 32, 67, 216, 304, 10, 4],
    },
    BaseGraphEntry {
        row: 40,
        column: 8,
        shifts: [137, 37, 80, 45, 144, 237, 84, 103],
    },
    BaseGraphEntry {
        row: 40,
        column: 17,
        shifts: [149, 312, 197, 96, 2, 135, 12, 30],
    },
    BaseGraphEntry {
        row: 40,
        column: 62,
        shifts: [0, 0, 0, 0, 0, 0, 0, 0],
    },
    BaseGraphEntry {
        row: 41,
        column: 1,
        shifts: [167, 52, 154, 23, 0, 123, 2, 53],
    },
    BaseGraphEntry {
        row: 41,
        column: 3,
        shifts: [173, 314, 47, 215, 0, 77, 75, 189],
    },
    BaseGraphEntry {
        row: 41,
        column: 9,
        shifts: [139, 139, 124, 60, 0, 25, 142, 215],
    },
    BaseGraphEntry {
        row: 41,
        column: 18,
        shifts: [151, 288, 207, 167, 183, 272, 128, 24],
    },
    BaseGraphEntry {
        row: 41,
        column: 63,
        shifts: [0, 0, 0, 0, 0, 0, 0, 0],
    },
    BaseGraphEntry {
        row: 42,
        column: 0,
        shifts: [149, 113, 226, 114, 27, 288, 163, 222],
    },
    BaseGraphEntry {
        row: 42,
        column: 4,
        shifts: [157, 14, 65, 91, 0, 83, 10, 170],
    },
    BaseGraphEntry {
        row: 42,
        column: 24,
        shifts: [137, 218, 126, 78, 35, 17, 162, 71],
    },
    BaseGraphEntry {
        row: 42,
        column: 64,
        shifts: [0, 0, 0, 0, 0, 0, 0, 0],
    },
    BaseGraphEntry {
        row: 43,
        column: 1,
        shifts: [151, 113, 228, 206, 52, 210, 1, 22],
    },
    BaseGraphEntry {
        row: 43,
        column: 16,
        shifts: [163, 132, 69, 22, 243, 3, 163, 127],
    },
    BaseGraphEntry {
        row: 43,
        column: 18,
        shifts: [173, 114, 176, 134, 0, 53, 99, 49],
    },
    BaseGraphEntry {
        row: 43,
        column: 25,
        shifts: [139, 168, 102, 161, 270, 167, 98, 125],
    },
    BaseGraphEntry {
        row: 43,
        column: 65,
        shifts: [0, 0, 0, 0, 0, 0, 0, 0],
    },
    BaseGraphEntry {
        row: 44,
        column: 0,
        shifts: [139, 80, 234, 84, 18, 79, 4, 191],
    },
    BaseGraphEntry {
        row: 44,
        column: 7,
        shifts: [157, 78, 227, 4, 0, 244, 6, 211],
    },
    BaseGraphEntry {
        row: 44,
        column: 9,
        shifts: [163, 163, 259, 9, 0, 293, 142, 187],
    },
    BaseGraphEntry {
        row: 44,
        column: 22,
        shifts: [173, 274, 260, 12, 57, 272, 3, 148],
    },
    BaseGraphEntry {
        row: 44,
        column: 66,
        shifts: [0, 0, 0, 0, 0, 0, 0, 0],
    },
    BaseGraphEntry {
        row: 45,
        column: 1,
        shifts: [149, 135, 101, 184, 168, 82, 181, 177],
    },
    BaseGraphEntry {
        row: 45,
        column: 6,
        shifts: [151, 149, 228, 121, 0, 67, 45, 114],
    },
    BaseGraphEntry {
        row: 45,
        column: 10,
        shifts: [167, 15, 126, 29, 144, 235, 153, 93],
    },
    BaseGraphEntry {
        row: 45,
        column: 67,
        shifts: [0, 0, 0, 0, 0, 0, 0, 0],
    },
];
