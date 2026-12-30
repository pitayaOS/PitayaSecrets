/* Copyright 2026 Alex Garcia
 * SPDX-License-Identifier: Apache-2.0
 * XcodeTests.mm: runs the tests of PitayaSecretsTests.cpp in Xcode. What is wrong, and in which line, is in the output. */
#import <XCTest/XCTest.h>

int allTests();

@interface XcodeTests : XCTestCase
@end

@implementation XcodeTests

- (void)testAll
{
	XCTAssertEqual(allTests(), 0);
}

@end
